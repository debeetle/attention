# 通知点击打开文章：DWP navigate → /read 阅读页，永不做无手势 window.open

推送只用 Apple Declarative Web Push（`web_push: 8030` + `navigate`）：经典 SW 推送在 app 挂起时依赖 webpushd 冷投递，而实测设备上该路径因 SpringBoard 的 web clip 映射解析失败被误路由到其它 web app（日志原文 "Couldn't find a web clip … Picking …"），推送静默丢失；且 SW push/notificationclick 监听器会造成后台唤醒。跳转方面：navigate 直指站外 URL 会加载进无任何返回手势的 webview（占住应用）；无手势 `window.open` 必触发每次重现的"允许/阻止"弹窗，并以无限超时的同步 IPC（`sendSync(CreateNewPage, Timeout::infinity())`）冻结主线程直至用户应答——即历史上的"8 秒白屏"。因此跨域文章一律 navigate 到 `/read?u=<链接>`，由阅读页 iframe 直载源文并提供常驻返回控件；同源链接直接打开。

## Considered Options

- **DWP + `/?open=` 中转页 + `window.open`（旧方案）**：弹窗 + 主线程冻结，真机三层证据（源码/页面信标/OS 日志）判死。
- **DWP navigate 直指文章**：占住 webview，无返回，真机判死（两次受控重测一致）。注：WHATWG Notifications 规范把激活行为定为**实现定义的二选一**（"navigate an existing top-level traversable" vs "create a fresh top-level traversable"），且无跨域规则——iOS 26 时代该项目曾表现为"切到 Safari 本体打开"，iOS 27 改为装进 webview，两者皆合规；此行为每版可变，不可依赖。
- **经典 SW push + notificationclick `clients.openWindow` 浮层**：体验最佳（系统浮层、可返回、无弹窗），但冷投递在本机误路由丢推送、且违背"不后台唤醒 SW"，已否决。若 Apple 修复 web clip 解析或为 DWP 增加浮层语义，可重议。
- **`navigate: x-safari-https://…` 私有 scheme 强制 Safari**：真机两测——PWA 正常打开、URL 被静默丢弃（无跳转、无报错、无异常）。激活路径把 navigate 交给 webview 导航而非 openURL，WKWebView 不认非 http(s) scheme，也不做 LaunchServices 移交；该 scheme 只在有原生代码显式调 openURL 的场景有效。死路，勿再试。
