# CONTEXT

本项目的领域词汇表。只放术语定义，不放实现细节。

## 术语

- **源文章 (source article)**：来自第三方 feed（sspai、ithome、Wikipedia 等）的一篇文章，位于本站之外的 URL。
- **通知点击 (notification tap)**：用户点按系统推送通知的动作。通知由 iOS 的声明式 Web 推送（Declarative Web Push）原生展示，不经过 Service Worker。
- **直达 (direct navigate)**：通知点击后不经过本站任何页面、直接打开源文章的路线。
- **中转 (relay)**：通知点击后先打开本站 PWA、再由页面把用户带往源文章的路线。
- **占住应用 (trap)**：源网页被加载进 PWA 自身的 webview 且没有任何返回入口，用户只能划掉应用才能回到 PWA 首页。任何通知打开方案都必须避免的结果。
- **系统浏览器面板 (in-app browser sheet)**：iOS 在 PWA 之上弹出的系统级浏览器层，自带关闭控件，关闭即回到 PWA。
- **阅读页 (reader)**：站内的文章阅读壳（`/read.html?u=<源文章URL>`），顶部固定返回栏 + 内嵌源文章，是通知点击的最终目的地。
