# 参与贡献

谢谢关注。这是个小项目，维护的人不多，改动小而聚焦的更容易合进来。

## 本地跑起来

```bash
git clone https://github.com/jaml87/wechat-ilink-muse-bridge
cd wechat-ilink-muse-bridge
pip install -r requirements.txt     # 唯一硬依赖：cryptography
export ILINK_DATA_DIR=/tmp/ilink-dev-data
python3 ilink.py qrcode             # 然后：python3 ilink.py login <id>
```

需要 Python 3.10+。两种驱动的说明：hook 部署看 `AGENTS.md`，
独立守护进程看 `daemon.py`。

## 跑测试

```bash
python3 -m unittest discover -s tests -v
```

测试全部离线跑，网络和 CDN 行为都是模拟的。每次改动请保证
整套测试全绿；修 bug 最好带一个「没这个修复就会失败」的用例。

## 几条规矩

- **核心客户端不加依赖。** `ilink.py` 只用 Python 标准库，
  外加媒体 CDN 的 AES 需要的 `cryptography`。新增运行时
  依赖的改动不会合。
- **绝不要提交数据目录。** 里面的 `session.json` 是登录凭证
  （见 `SECURITY.md`）。贴日志或截图前，先把 token 和用户 ID
  抹掉。
- **协议坑在代码注释里写明是有原因的**（媒体上传两处枚举/编码
  不一致、消息与媒体类型对照表等）。动那块代码时，请保持
  注释准确。
- **一个 PR 只做一件事。** 比小修复大的改动，先开 issue 把
  方向聊定，再写代码。
- 风格跟现有代码保持一致：注释说明为什么，提交信息写清
  改了什么、为什么改。

## 报 bug

用仓库的 bug 模板，写明驱动方式（hook / daemon / Docker）、
Python 版本和相关日志——贴之前记得去掉 token 和 session 数据。
