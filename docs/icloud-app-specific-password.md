# Create an app-specific password for iCloud Contacts

Use the same Apple Account you connected to Apple Find. Apple requires two-factor authentication on that account before you can create an app-specific password.

1. Sign in at [account.apple.com](https://account.apple.com/).
2. Open **Sign-In and Security → App-Specific Passwords**.
3. Choose **Generate an app-specific password**, use a label such as `Apple Find – Home Assistant`, and follow the onscreen prompts.
4. Once your shared contacts are available in Home Assistant, open **Apple Find → Configure → Fill in names from iCloud Contacts**. Paste the password into **iCloud Contacts app-specific password** and select **Submit**. If you already have a Find My friend registration, this form also appears during setup.

If you want to check which contacts are synced to iCloud, use the web portal for your account. For most accounts, open [icloud.com](https://www.icloud.com/). If your iCloud service is operated by GCBD in mainland China, open [icloud.com.cn](https://www.icloud.com.cn/). In either case, generate the app-specific password at [account.apple.com](https://account.apple.com/).

Apple Find reads your iCloud Contacts once per submission and keeps only the matched names. To update the names later, re-enter the password. Leave the field blank to skip matching. You can revoke the password from **App-Specific Passwords** on your Apple Account page.

If matching fails, the dialog keeps the password in the field so you can retry or correct it. The password is cleared when matching succeeds or you close the dialog.

[Apple Support instructions](https://support.apple.com/en-us/102654)

## 中文指南

请使用已连接到 Apple Find 的同一个 Apple 账户。该账户需要开启双重认证。

1. 登录 [account.apple.com](https://account.apple.com/)。
2. 打开 **登录与安全 → App 专用密码**。
3. 选择 **生成 App 专用密码**，用 `Apple Find – Home Assistant` 之类的名称做标记，按页面提示生成。
4. 等共享联系人在 Home Assistant 中可用后，打开 **Apple Find → 配置 → 从 iCloud 通讯录填充联系人姓名**，将密码粘贴到 **iCloud 通讯录 App 专用密码** 输入框并提交。如果已有「查找」好友注册，设置集成时也会显示此表单。

如果想确认哪些联系人已同步到 iCloud，请打开适合你账户的 iCloud 网页。大多数账户使用 [icloud.com](https://www.icloud.com/)。如果你的 iCloud 由中国大陆的云上贵州运营，请打开 [icloud.com.cn](https://www.icloud.com.cn/)。两种账户都在 [account.apple.com](https://account.apple.com/) 生成 App 专用密码。

Apple Find 每次提交只读取一次 iCloud 通讯录，只保留匹配到的姓名。之后要更新姓名时，请重新输入密码。留空提交即可跳过本次匹配。你也可以在 Apple 账户的 **App 专用密码** 页面撤销密码。

如果匹配失败，密码会暂时保留在当前输入框里，可以直接重试或修改。匹配成功或关闭对话框时，密码就会清除。

[Apple 官方说明](https://support.apple.com/zh-cn/102654)
