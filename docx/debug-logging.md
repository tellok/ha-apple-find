# 如何开启、导出并分享 Apple Find 的调试日志

需要排查设备或好友位置更新问题时，可以只为 Apple Find 开启调试日志（DEBUG）。Home Assistant 的英文界面把这个开关称为 **Enable debug logging**，菜单按名称显示日志级别。

![在 Apple Find 集成页打开右上角菜单，开启调试日志，复现问题后再次打开菜单并关闭调试日志以下载文件](apple-find-debug-log.gif)

1. 在 Home Assistant 打开 **设置 → 设备与服务 → 集成 → Apple Find**。点击页面右上角、问号旁边的 **⋮**。动画从这里开始。
2. 选择 **Enable debug logging**（启用调试日志）。
3. 保持日志开启，重现一次要排查的问题，记下发生时间和时区。如果问题是联系人位置缺失或长时间没有更新，让日志记录至少五分钟，以覆盖一次联系人发现周期。
4. 回到 Apple Find 集成页，再次点击右上角的 **⋮**。
5. 选择 **Disable debug logging**（停用调试日志）。这一步会结束记录并触发浏览器下载。如浏览器询问保存位置，选择一个本地目录。
6. 在浏览器的下载列表中找到以 `home-assistant_apple_find_` 开头的 `.log` 文件，用文本编辑器打开一份副本。保留故障前后的时间戳、日志级别、模块名和错误码，把账户、联系人姓名、设备名和坐标替换为演示值，例如 `demo@example.com`、`Demo Contact` 和 `Demo Phone`。删除可能出现的密码、验证码、令牌和密钥，并检查其他集成写入的内容。在对应的 GitHub Issue 中附上已脱敏的日志片段、复现时间和时区，以及 Home Assistant 和 Apple Find 的版本。
