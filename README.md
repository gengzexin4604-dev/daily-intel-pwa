# 每日情报 · 安卓手机 PWA（0-Token · 电脑关机也能自动更新）

> **特点**：完全基于 GitHub Actions + GitHub Pages 免费运行（无需购买/注册额外服务器），电脑彻底关机也能每天 **07:30 / 21:00** 自动抓取最新情报并加密更新，手机桌面独立图标全屏打开如原生 App。

---

## 零基础 4 步上线指南（约 5 分钟）

### 第 1 步：在 GitHub 建一个新仓库
1. 打开 https://github.com/new
2. Repository name 填 `daily-intel-pwa`（随便起名都行），可见性选 **Public**（免费开启 GitHub Pages 必需；放心：**你的股票代码、城市、口令和情报正文全在加密 Secrets 和 AES-256-GCM 密文里，公开仓库里 100% 零个人隐私！**）。
3. 点 **Create repository**。

### 第 2 步：在 GitHub 仓库里填 2 个加密 Secret（保护隐私）
进入新建仓库的 **Settings → Secrets and variables → Actions → New repository secret**，依次添加：
1. Name: `INTEL_PASSPHRASE`
   - Secret: 填你自己设定的手机解锁口令（例如 `886622` 或任意字母数字组合，请记住它）。
2. Name: `INTEL_CONFIG_JSON`
   - Secret: 把你本地的专属配置 JSON 粘进去（由总主控另行提供在本机安全文档中，**绝不写进仓库代码**）。

### 第 3 步：开启 GitHub Pages 并推送本地代码
1. 进入仓库 **Settings → Pages → Build and deployment → Source**，下拉选 **GitHub Actions**。
2. 在你电脑上打开终端进入 `E:\项目包\每日情报PWA`，执行以下命令推送（把 `<你的用户名>` 换成你的 GitHub 用户名）：
   ```powershell
   cd E:\项目包\每日情报PWA
   git init -b main
   git add .
   git commit -m "init daily intel PWA"
   git remote add origin https://github.com/<你的用户名>/daily-intel-pwa.git
   git push -u origin main
   ```
3. 推送后，打开 GitHub 仓库的 **Actions** 页签 → 点左侧 `Daily Intel 0-Token PWA Auto Update` → 点右侧 **Run workflow** 手动跑一次，约 30 秒变绿即上线！

### 第 4 步：安卓手机安装到桌面（变身原生感 App）
1. 在安卓手机浏览器（Chrome / Edge / 华为浏览器均可）打开你的专属网址：
   `https://<你的用户名>.github.io/daily-intel-pwa/`
2. 首次打开输入你第 2 步设的 `INTEL_PASSPHRASE` 解锁（手机自动记住，以后免输）。
3. 点浏览器右上角菜单 **`⋮`** → 点 **「安装应用」** 或 **「添加到主屏幕」** → 手机桌面立刻多出一个 **「每日情报」** App 图标，全屏打开、底部四栏切换、随时点右上角「↻ 刷新」！

*(可选国内加速：如以后发现安卓直连 `github.io` 偶尔慢，可将同一个 GitHub 仓库免费绑定到 Cloudflare Pages，零代码改动即可国内秒开。)*
