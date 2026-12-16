#!/usr/bin/env bash
# iLink 微信分身：长轮询收消息（hook 版）
# 每一轮脚本运行 = 一次 getupdates 长轮询（服务端 hold 最多 35s，有消息立刻返回）。
# 有新消息 -> 写入 pending 队列并 wake，由 worker agent 生成回复；
# 无消息/出错 -> silent。
# poll 是两段式的：ilink.py poll 只拉取、不推进游标不记去重 ID；本脚本把
# 批次原子落盘 pending 之后才调 ilink.py commit 提交。任何一步崩溃，
# 消息都会在下一轮被重新拉到——宁可重复，绝不丢失。
# 告警闭环（alert-state.json 状态机）：
#   - token 过期：首次立即 wake 报一次，之后每小时复报一次（payload 带 repeat/hours）
#   - 轮询连续失败：满 10 分钟才报（防抖动误报），之后每小时复报一次
#   - 恢复：曾告警过的异常恢复正常后 wake 一次 recovered（报好不只报坏）；
#     短暂抖动未告警的静默清除状态
#   - worker 卡住：processing 超 10 分钟被回收/合并时记 stuck 起点，积压超 10 分钟
#   - 认领防覆盖：processing 新鲜（<=10 分钟）时不 wake 新 pending，避免第二个
#     worker 认领时覆盖正在处理的那批；processing 过期且 pending 非空时由
#     ilink.py queue-merge-processing 按 message_id 去重前置合并后再 wake
#     随 pending 的 wake 带 stuck_alert（每小时至多一次）
# 可靠性补强：
#   - 单实例锁（flock）：重叠触发时后到的实例安静退出，防两个实例在
#     查队列→poll→落盘→commit→唤醒全程互相覆盖
#   - pending 损坏隔离：队列文件不可解析时改名 .corrupt-<epoch> 保留
#     现场并在日志打 PENDING_CORRUPT 标记，绝不当成空队列覆盖或静默卡死
#   - commit 待提交账本：commit 前先把 payload 原子落盘到
#     ilink-commit-pending.json，成功才删；失败时下一轮开头先补交，
#     补交成功前不 poll——commit 失败只是延迟，不与重拉交叠出重复处理
# 存活心跳（2026-10-25）：
#   - 每轮拿锁成功后 touch ilink-heartbeat；安静轮次不写 poll.log，
#     唯独心跳能证明 hook 活着，供 ilink.py watchdog 看门
set -euo pipefail
umask 077
source "$HATCH_HOOK_RUNTIME"

# Paths are parameterized for this public example. In production these point
# at the bridge's data dir and the hook state dir.
BRIDGE=${ILINK_DATA_DIR:-$HOME/wechat-ilink-data}
# Every ilink.py subcommand must see the same data dir as $BRIDGE;
# without this, poll/commit read <script dir>/data while the merge
# helpers read $BRIDGE -- two different bridges.
export ILINK_DATA_DIR="$BRIDGE"
# Canonical name/default match `ilink.py health` (ILINK_HOOK_STATE_DIR,
# ~/hooks/state) — the two MUST agree or health inspects an empty dir.
# ILINK_HOOK_STATE is the legacy name, still honored as an alias.
STATE_DIR=${ILINK_HOOK_STATE_DIR:-${ILINK_HOOK_STATE:-$HOME/hooks/state}}
mkdir -p "$STATE_DIR" "$BRIDGE"
chmod 700 "$STATE_DIR" "$BRIDGE" 2>/dev/null || true
# 单实例锁：用 fd 持有 flock 到脚本结束（不要用 flock 命令包裹子命令，
# 那样会漏掉段落）。拿不到锁 = 已有实例在跑，安静退出即可，不是错误。
exec 9>"$STATE_DIR/ilink-watch.lock"
if ! flock -n 9; then
  exit 0
fi
# 共享驱动锁（daemon/hook 二选一落到锁上，不只靠文档）：
# daemon 常驻时会一直持有 $STATE_DIR/ilink-driver.lock；本脚本每轮
# 尝试非阻塞拿同一把锁，拿不到 = daemon 在跑，本轮安静退出，不
# touch 心跳、不 poll、不 wake。反过来，daemon 启动时会先看
# ilink-heartbeat 是否新鲜（本脚本每轮都 touch），新鲜就拒绝启动，
# 所以先跑起来的驱动赢，后到的安静让路。两把锁分工不同：
# ilink-watch.lock 防 hook 自己重叠，ilink-driver.lock 防 hook 与
# daemon 互抢。注意顺序：驱动锁检查必须在 touch 心跳之前，否则
# 一个被 daemon 挡住的 hook 轮次也会刷新心跳，误导 daemon 以为
# hook 还活着。
exec 8>"$STATE_DIR/ilink-driver.lock"
if ! flock -n 8; then
  exit 0
fi
# 存活心跳：每轮都 touch，看门狗凭它判断 hook 是不是还在跑。
# 拿不到锁的实例安静退出，不 touch。
touch "$STATE_DIR/ilink-heartbeat"
PENDING=$STATE_DIR/ilink-pending.json
PROC=$STATE_DIR/ilink-processing.json
WARM=$STATE_DIR/ilink-warm.json
COMMIT_PENDING=$STATE_DIR/ilink-commit-pending.json
RESCAN=$BRIDGE/rescan_notified
POLLLOG=$BRIDGE/poll.log
ALERT=$BRIDGE/alert-state.json
DRY=${HATCH_HOOK_DRY_RUN:-0}
NOW=$(date +%s)

now() { date '+%Y-%m-%d %H:%M:%S'; }

# 带时间戳的一行日志进 poll.log（脚本平时落痕的地方；dry-run 不写）
log_line() {
  [ "$DRY" = "1" ] && return 0
  echo "[$(now)] $1" >> "$POLLLOG"
  trim_poll_log
}

# poll.log 上限：health 只读最后一行，但脚本只追加从不截断，文件会
# 无限增长。每次写日志后只保留最近 500 行（安静轮次不写日志，所以
# 截断本身很廉价；单实例锁保证截断时没有别的实例在写）。
trim_poll_log() {
  [ "$DRY" = "1" ] && return 0
  [ -f "$POLLLOG" ] || return 0
  local n
  n=$(wc -l < "$POLLLOG" 2>/dev/null || echo 0)
  if [ "$n" -gt 500 ] 2>/dev/null; then
    tail -n 500 "$POLLLOG" > "$POLLLOG.trim.$$" && chmod 600 "$POLLLOG.trim.$$" && mv "$POLLLOG.trim.$$" "$POLLLOG"
  fi
}

# 队列文件三态计数：空/不存在 -> 0；合法队列（对象 + .msgs 数组）-> 条数；
# 损坏或结构不对 -> 立即隔离改名保留现场、日志打 PENDING_CORRUPT
# 标记、本轮按 0 处理。绝不把损坏文件当成空队列：当 0 条会被上层
# 覆盖（丢消息）或误判成"队列已空"而静默卡死。
queue_count() {
  local path=$1 n iso
  [ -s "$path" ] || { echo 0; return; }
  # Strict shape check, not just "parses as JSON": a file like
  # {"msgs": "invalid"} parses fine but is not a queue. Counting it
  # as 0 used to send the script down the silent "pending file empty"
  # branch forever (the pending branch never reaches poll), a quiet
  # total stall. Anything misshapen quarantines like corrupt input.
  if ! jq -e 'type == "object" and (.msgs | type == "array")' "$path" >/dev/null 2>&1; then
    # $$ in the name: two quarantines in the same second must not
    # clobber each other (epoch seconds alone collide).
    iso="$path.corrupt-$(date +%s)-$$"
    if mv "$path" "$iso" 2>/dev/null; then
      log_line "PENDING_CORRUPT: $path unparseable, quarantined as $iso"
      log "PENDING_CORRUPT: quarantined $path as $iso"
    fi
    echo 0
    return
  fi
  n=$(jq '[.msgs[]?] | length' "$path" 2>/dev/null || echo 0)
  echo "${n:-0}"
}

# commit 待提交账本补交：上一轮 commit 失败时 payload 留在
# ilink-commit-pending.json。本轮 poll 之前先补交：成功删账本、继续；
# 失败打 COMMIT_RETRY_FAILED 并返回非 0，本轮跳过 poll（旧批次未提交
# 前拉新批次会交叠）。账本本身损坏则隔离丢弃并明确打标记——payload
# 丢了游标就停在原地，下轮 poll 会把这批消息原样重拉，不丢消息。
flush_commit_pending() {
  [ -f "$COMMIT_PENDING" ] || return 0
  [ "$DRY" = "1" ] && return 0
  local payload iso
  # Shape check aligned with cmd_commit's own rejection rules, not
  # just "parses as an object": a ledger like {"ids": "7"} parses
  # fine but commit rejects it deterministically every round, which
  # used to stall polling silently forever (heartbeat stays fresh,
  # so the watchdog sees nothing). Misshapen quarantines exactly
  # like unparseable: commit validates before writing anything, so
  # discarding the ledger loses nothing -- the batch is re-fetched.
  if ! jq -e 'type == "object"
      and ((has("ids") | not) or .ids == null or .ids == false
           or ((.ids | type) == "array" and (.ids | length) <= 10000
               and all(.ids[]; type == "string"
                       or (type == "number" and . == floor))))
      and ((has("cursor") | not) or .cursor == null
           or (.cursor | type) == "string")' \
      "$COMMIT_PENDING" >/dev/null 2>&1; then
    iso="$COMMIT_PENDING.corrupt-$(date +%s)-$$"
    mv "$COMMIT_PENDING" "$iso" 2>/dev/null || rm -f "$COMMIT_PENDING"
    log_line "COMMIT_PENDING_CORRUPT: $COMMIT_PENDING unparseable or misshapen, quarantined as $iso; its batch will be re-fetched"
    log "COMMIT_PENDING_CORRUPT: quarantined $COMMIT_PENDING as $iso"
    return 0
  fi
  payload=$(jq -c '.' "$COMMIT_PENDING")
  if printf '%s' "$payload" | python3 "${ILINK_CLIENT:-$BRIDGE/ilink.py}" commit >/dev/null 2>&1; then
    rm -f "$COMMIT_PENDING"
    log "retried pending commit OK"
    return 0
  fi
  log_line "COMMIT_RETRY_FAILED: $COMMIT_PENDING still uncommitted, poll skipped this round"
  log "commit retry failed, poll skipped this round"
  return 1
}

# 热态守候：worker 回复后不退出、由 ilink-warm-wait.sh 维护 ilink-warm.json
# 标记（心跳 + 总时长上限）。心跳新鲜（<=45s）且未过总上限时，说明已有一个
# 上下文就绪的 worker 在盯着队列——本脚本只管落盘/点亮输入，不再重复 wake；
# 标记过期即视为 worker 已死，自动恢复正常 wake（自愈）。
warm_alive() {
  [ -f "$WARM" ] || return 1
  local hb until_n
  hb=$(jq -r '.heartbeat // 0' "$WARM" 2>/dev/null || echo 0)
  until_n=$(jq -r '.until // 0' "$WARM" 2>/dev/null || echo 0)
  case "$hb" in ''|*[!0-9]*) return 1 ;; esac
  case "$until_n" in ''|*[!0-9]*) return 1 ;; esac
  # A heartbeat stamped in the future (clock stepped back after the
  # worker died, or a hand-edited marker) is not a live worker:
  # NOW-hb would be negative and pass the freshness test for as
  # long as until stays ahead, suppressing every wake. Allow 5s
  # of clock skew; beyond that the marker counts as dead and the
  # normal wake resumes (a truly live worker just gets one extra
  # wake, arbitrated by the atomic claim).
  [ "$hb" -le $((NOW + 5)) ] && [ $((NOW - hb)) -le 45 ] \
    && [ "$until_n" -gt "$NOW" ]
}

# processing 新鲜 = 有 worker 正在处理一批（认领 ctime 在 10 分钟内）。
# 此时 pending 里再有新批次也不能 wake 第二个 worker：它认领时会覆盖
# processing 里那批的队列副本。处理中的 worker 发送前会复查 pending
# 并合并；若已过复查点，回复后 warm-wait 会看到 pending，或 processing
# 消失后下一轮正常 wake——不会卡死。
processing_fresh() {
  [ -f "$PROC" ] && [ -z "$(find "$PROC" -cmin +10 2>/dev/null || true)" ]
}

# 告警状态读写（jq，原子写；dry-run 不写状态，保持纯净）
# astate 只认纯数字：字段被手改/损坏成字符串、浮点、负数时一律回 0。
# 否则整数比较与算术展开会在 set -u 下崩掉告警分支（心跳已 touch，
# 看门狗还看不出来），且毒字段不被清理、每轮重复崩。回 0 后分支
# 照常走，aset 随即把正常值写回，状态自愈。
astate() {
  local v
  v=$(jq -r ".$1 // 0" "$ALERT" 2>/dev/null || echo 0)
  case "$v" in ''|*[!0-9]*) echo 0 ;; *) echo "$v" ;; esac
}
aset() {
  [ "$DRY" = "1" ] && return 0
  local tmp="$ALERT.tmp.$$"
  if [ -f "$ALERT" ]; then
    jq --argjson v "$2" ".$1 = \$v" "$ALERT" > "$tmp" 2>/dev/null || echo '{}' > "$tmp"
  else
    jq -n --argjson v "$2" "{\"$1\": \$v}" > "$tmp" 2>/dev/null || echo '{}' > "$tmp"
  fi
  mv "$tmp" "$ALERT" 2>/dev/null || true
}

# 更新提醒：每小时最多跑一次 version-check --notify（后台跑，不阻塞
# 消息处理；未订阅时它只打印 NO_SUBSCRIBERS，不发任何消息）
vc_last=$(astate vc_last)
case "$vc_last" in ''|*[!0-9]*) vc_last=0 ;; esac
if [ "$vc_last" -eq 0 ] || [ $((NOW - vc_last)) -ge 3600 ]; then
  aset vc_last "$NOW"
  if [ "$DRY" != "1" ]; then
    (python3 "${ILINK_CLIENT:-$BRIDGE/ilink.py}" version-check --notify >/dev/null 2>&1 &) || true
  else
    silent "dry-run: would run version-check --notify"
  fi
fi

# 崩溃恢复：上一个 worker 超过 10 分钟没处理完，把消息退回 pending。
# 注意：必须用 -cmin（inode 变更时间）而非 -mmin（内容修改时间）：
# worker 认领队列（ln+rm）时 mtime 保留为消息落盘时间，若消息在 pending
# 里积压超过 10 分钟，认领瞬间就会被误判过期、打回 pending 形成乒乓循环。
# 认领会刷新 ctime，ctime 才是真正的“被认领时间”。
# pending 为空时直接 mv 回收；pending 非空时绝不能 mv 覆盖（覆盖即永久
# 丢失），改由 ilink.py queue-merge-processing 把 processing 的消息按
# message_id 去重前置并入 pending（原子写、任一文件损坏则不动并告警）。
# 后台下载重试完成队列（r3-p6）：把 download_done.json 里的合成条目
# 并入 pending 再走下面的唤醒逻辑，worker 才能及时处理迟到的文件。
# 合并在 ilink.py 内原子完成；pending 损坏时不动完成队列、下轮再试。
if [ "$DRY" != "1" ]; then
  done_merged=$(ILINK_DATA_DIR="$BRIDGE" python3 "${ILINK_CLIENT:-$BRIDGE/ilink.py}" download-done-merge "$PENDING" 2>/dev/null || echo 0)
  case "$done_merged" in ''|*[!0-9]*) done_merged=0 ;; esac
  if [ "$done_merged" -gt 0 ]; then
    log "merged $done_merged completed background download(s) into pending"
  fi
fi
pending_msgs=$(queue_count "$PENDING")
if [ -f "$PROC" ] && [ -n "$(find "$PROC" -cmin +10 2>/dev/null || true)" ]; then
  if [ "${pending_msgs:-0}" -eq 0 ]; then
    mv "$PROC" "$PENDING"
    log "recovered stale processing file to pending"
  elif [ "$DRY" != "1" ]; then
    merged=$(ILINK_DATA_DIR="$BRIDGE" python3 "${ILINK_CLIENT:-$BRIDGE/ilink.py}" queue-merge-processing "$PENDING" "$PROC" 2>/dev/null || echo -1)
    case "$merged" in
      ''|*[!0-9-]*) merged=-1 ;;
    esac
    if [ "$merged" -ge 0 ] 2>/dev/null; then
      log "merged $merged stale processing message(s) into pending"
    else
      # 任一队列损坏：不动任何文件，记日志 + 卡住计时，下面照常 wake
      # pending 带 stuck_alert，让人来处理现场。
      log_line "PROCESSING_MERGE_FAILED: stale processing not merged (corrupt queue?), left in place"
      log "PROCESSING_MERGE_FAILED: stale processing left in place"
    fi
  fi
  # 卡住计时：能被回收/合并说明这一轮处理至少已卡了 10 分钟，起点回拨 600 秒
  if [ "$(astate stuck_since)" -eq 0 ]; then
    aset stuck_since $((NOW - 600))
  fi
fi

# 有未处理的消息（上一轮拉到、agent 还没吃完）：直接 wake，不再拉新的
if [ -s "$PENDING" ]; then
  cnt=$(queue_count "$PENDING")
  if [ "$cnt" -gt 0 ] 2>/dev/null; then
    log "pending $cnt messages waiting"
    # Leftover batches also light the typing indicator (owner only),
    # throttled to once per 30s and capped at 3s: this branch runs
    # every hook round while a batch waits, and a slow typing call
    # must never delay the wake behind it.
    typing_last=$(astate typing_leftover_last)
    case "$typing_last" in ''|*[!0-9]*) typing_last=0 ;; esac
    if [ $((NOW - typing_last)) -ge 30 ]; then
      owner=$(jq -r '.owner_id // empty' "$BRIDGE/owner.json" 2>/dev/null || true)
      sender=$(jq -r '.msgs[0].from_user_id // empty' "$PENDING" 2>/dev/null || true)
      if [ -n "$owner" ] && [ "$sender" = "$owner" ]; then
        aset typing_leftover_last "$NOW"
        timeout 3 python3 "${ILINK_CLIENT:-$BRIDGE/ilink.py}" typing "$sender" start >/dev/null 2>&1 || true
      fi
    fi
    # 卡住告警：积压起点距今 >=10 分钟且距上次告警 >=1 小时，随 wake 带出
    extra=""
    stuck_since=$(astate stuck_since)
    stuck_last=$(astate stuck_last)
    if [ "$stuck_since" -gt 0 ] && [ $((NOW - stuck_since)) -ge 600 ] \
       && [ $((NOW - stuck_last)) -ge 3600 ]; then
      aset stuck_last "$NOW"
      extra=",\"stuck_alert\":true,\"stuck_minutes\":$(( (NOW - stuck_since) / 60 ))"
    fi
    if processing_fresh; then
      # 有 worker 正在处理上一批：不 wake 第二个，免得认领覆盖。
      log "processing in flight, $cnt pending left to current worker"
      silent "processing in flight"
    elif warm_alive; then
      log "warm worker on duty, $cnt pending left to it"
      silent "warm worker on duty"
    else
      wake "pending_wechat_messages" "{\"count\":$cnt,\"pending_file\":\"$PENDING\"$extra}"
    fi
  else
    silent "pending file empty"
  fi
  # 分支已结束（wake/silent 为最后调用）
elif ! flush_commit_pending; then
  # 上一轮的 commit 还没补交成功：本轮不 poll，避免新批次与未提交的
  # 旧批次交叠（补交成功后旧批次的游标才推进，届时正常拉新消息）
  silent "commit retry pending, poll skipped"
else
  # 长轮询一轮（服务端 hold 住最多 35s）。timeout 120 封顶：poll 本身
  # 是纯拉取（不推进游标、不记去重），超时只是本轮无结果、下轮重拉，
  # 但能防止病态媒体批次把队列拖住数十分钟（单实例锁会让后续轮次
  # 安静退出，队列实际停滞）。
  out=$(timeout 120 python3 "${ILINK_CLIENT:-$BRIDGE/ilink.py}" poll 2>/dev/null || true)

  if [[ "$out" == TOKEN_STALE* ]]; then
    # -14 退避窗口内：token 可能自愈，不告警、不记 poll 故障，下轮再看
    silent "token stale, backoff in progress"
  elif [[ "$out" == NO_TOKEN* ]] || [[ "$out" == TOKEN_EXPIRED* ]]; then
    exp_since=$(astate exp_since)
    exp_last=$(astate exp_last)
    if [ "$exp_since" -eq 0 ]; then
      # 首次过期：立即报一次（rescan_notified 标记保留作兼容，成功轮询时清除）
      aset exp_since "$NOW"
      aset exp_last "$NOW"
      if [ "$DRY" != "1" ]; then
        touch "$RESCAN"
        wake "token_expired" "{}"
      else
        silent "dry-run: would set expiry state and wake token_expired"
      fi
    elif [ $((NOW - exp_last)) -ge 3600 ]; then
      # 长时间未恢复：每小时复报一次
      aset exp_last "$NOW"
      if [ "$DRY" != "1" ]; then
        wake "token_expired" "{\"repeat\":true,\"hours\":$(( (NOW - exp_since) / 3600 ))}"
      else
        silent "dry-run: would repeat token_expired alert"
      fi
    else
      silent "token expired, repeat alert throttled"
    fi
  elif [[ "$out" == POLL_ERROR* ]] || ! printf '%s' "$out" | jq -e 'type == "object" and has("msgs")' >/dev/null 2>&1; then
    # POLL_ERROR，或 poll 进程硬崩溃（空输出/非法 JSON/缺 msgs 字段）。
    # 崩溃若不进本分支，会被误判成"没有新消息"、故障永远不告警。
    if [ "$DRY" != "1" ]; then
      echo "[$(now)] $(printf '%s' "${out:-POLL_CRASH:empty-or-invalid-output}" | head -c 200)" >> "$POLLLOG"
      trim_poll_log
    fi
    err_since=$(astate err_since)
    if [ "$err_since" -eq 0 ]; then
      aset err_since "$NOW"
      err_since=$NOW
    fi
    err_last=$(astate err_last)
    err_dur=$((NOW - err_since))
    if [ "$err_dur" -ge 600 ] && { [ "$err_last" -eq 0 ] || [ $((NOW - err_last)) -ge 3600 ]; }; then
      # 连续失败满 10 分钟才报（抖动通常几分钟内自愈），之后每小时复报
      aset err_last "$NOW"
      if [ "$DRY" != "1" ]; then
        wake "poll_failing" "{\"minutes\":$((err_dur / 60))}"
      else
        silent "dry-run: would wake poll_failing"
      fi
    else
      silent "poll error"
    fi
  else
    # 轮询成功：先做恢复记账（曾告警过的异常恢复了要报平安）
    recovered=""
    exp_since=$(astate exp_since)
    err_since=$(astate err_since)
    # 卡住事件收尾：队列已排空（无 pending 才进本分支）且无人处理中，清状态
    if [ ! -f "$PROC" ] && [ "$(astate stuck_since)" -gt 0 ]; then
      aset stuck_since 0
      aset stuck_last 0
    fi
    if [ "$exp_since" -gt 0 ]; then
      recovered="{\"kind\":\"token\",\"minutes\":$(( (NOW - exp_since) / 60 ))}"
      aset exp_since 0
      aset exp_last 0
      if [ "$DRY" != "1" ]; then rm -f "$RESCAN"; fi
    elif [ "$err_since" -gt 0 ]; then
      if [ "$(astate err_last)" -gt 0 ]; then
        recovered="{\"kind\":\"poll_error\",\"minutes\":$(( (NOW - err_since) / 60 ))}"
      fi
      aset err_since 0
      aset err_last 0
    fi
    cnt=$(printf '%s' "$out" | jq '[.msgs[]?] | length' 2>/dev/null || echo 0)
    commit_json=$(printf '%s' "$out" | jq -c '.commit // empty' 2>/dev/null || true)
    # 提交本轮 poll（推进游标 + 记 seen）：只能在批次可靠落盘之后调用。
    # payload 先原子落盘成待提交账本再调 commit、成功才删账本：进程在
    # 前后任一步崩溃，账本都还在，下轮开头先补交（见 flush_commit_pending）。
    # 失败不中断本轮（批次已在队列里、worker 照常处理），COMMIT_FAILED
    # 记入 poll.log 并注明账本位置——失败只是延迟，不与重拉交叠。
    do_commit() {
      if [ "$DRY" != "1" ] && [ -n "$commit_json" ]; then
        local ctmp="$COMMIT_PENDING.tmp.$$"
        printf '%s' "$commit_json" > "$ctmp" && chmod 600 "$ctmp" && mv "$ctmp" "$COMMIT_PENDING"
        if printf '%s' "$commit_json" | python3 "${ILINK_CLIENT:-$BRIDGE/ilink.py}" commit >/dev/null 2>&1; then
          rm -f "$COMMIT_PENDING"
        else
          echo "[$(now)] COMMIT_FAILED: payload kept in $COMMIT_PENDING, retried next round" >> "$POLLLOG"
          trim_poll_log
        fi
      fi
    }
    if [ "${cnt:-0}" -gt 0 ] 2>/dev/null; then
      if [ "$DRY" = "1" ]; then
        # dry 不落盘、不提交：消息留给正式轮询去拉，避免重复入队
        silent "dry-run: $cnt messages fetched, left uncommitted for live poll"
      else
        # 原子写入 pending（只写 msgs，保持队列文件既有格式）
        tmp="$PENDING.tmp.$$"
        printf '%s' "$out" | jq -c '{msgs}' > "$tmp"
        chmod 600 "$tmp"
        mv "$tmp" "$PENDING"
        log "received $cnt messages"
        # Light the "typing..." indicator the moment the batch lands (owner
        # only) instead of waiting for the worker agent to boot — the worker's
        # own typing start then just acts as a keep-alive refresh.
        owner=$(jq -r '.owner_id // empty' "$BRIDGE/owner.json" 2>/dev/null || true)
        sender=$(printf '%s' "$out" | jq -r '.msgs[0].from_user_id // empty' 2>/dev/null || true)
        if [ -n "$owner" ] && [ "$sender" = "$owner" ]; then
          timeout 3 python3 "${ILINK_CLIENT:-$BRIDGE/ilink.py}" typing "$sender" start >/dev/null 2>&1 || true
        fi
        do_commit
        rec_extra=""
        if [ -n "$recovered" ]; then rec_extra=",\"recovered\":$recovered"; fi
        if [ -z "$recovered" ] && processing_fresh; then
          # 正在处理的 worker 发送前复查或 warm-wait 时会吃掉这批；
          # 不 wake 第二个 worker，免得认领覆盖 processing。
          log "processing in flight, batch left to current worker"
          silent "processing in flight"
        elif [ -z "$recovered" ] && warm_alive; then
          # 守候中的 worker 会在数秒内自己认领；带 recovered 时照常 wake，
          # 免得恢复通知被吞掉（双 worker 靠 ln 防覆盖认领仲裁）
          log "warm worker on duty, batch left to it"
          silent "warm worker on duty"
        else
          wake "new_wechat_messages" "{\"count\":$cnt,\"pending_file\":\"$PENDING\"$rec_extra}"
        fi
      fi
    elif [ -n "$recovered" ]; then
      do_commit
      if [ "$DRY" != "1" ]; then
        wake "recovered" "$recovered"
      else
        silent "dry-run: would wake recovered"
      fi
    else
      do_commit
      silent "no new messages"
    fi
  fi
fi
