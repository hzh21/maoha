/* 移动端页面截图 + 前端报错捕获 */
const puppeteer = require("puppeteer-core");

const BASE = process.env.MAOHA_URL || "http://1.2.3.4:8080";
const TOKEN = process.env.MAOHA_TOKEN || "";
const OUT = process.env.OUT_DIR || ".";

(async () => {
  const browser = await puppeteer.launch({
    executablePath: "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
    headless: "new",
    args: ["--no-sandbox", "--disable-gpu", "--hide-scrollbars"]
  });
  const page = await browser.newPage();
  await page.setViewport({ width: 390, height: 844, deviceScaleFactor: 2, isMobile: true, hasTouch: true });

  const errors = [];
  page.on("console", m => { if (m.type() === "error") errors.push("console: " + m.text()); });
  page.on("pageerror", e => errors.push("pageerror: " + e.message));
  page.on("requestfailed", r => errors.push("reqfail: " + r.url() + " " + (r.failure() || {}).errorText));

  await page.goto(BASE + "/", { waitUntil: "networkidle2", timeout: 30000 });
  await page.screenshot({ path: OUT + "/m1_login.png" });

  await page.type("#token", TOKEN, { delay: 20 });
  await page.click("#login-btn");
  await page.waitForSelector("#app:not(.hide)", { timeout: 15000 });
  // 等 status 首轮返回
  await new Promise(r => setTimeout(r, 6000));
  await page.screenshot({ path: OUT + "/m2_ctrl.png" });

  // 数据页
  await page.click('.tabbar button[data-tab="data"]');
  await new Promise(r => setTimeout(r, 9000));
  await page.screenshot({ path: OUT + "/m3_data.png", fullPage: true });

  // 设置页
  await page.click('.tabbar button[data-tab="set"]');
  await new Promise(r => setTimeout(r, 1200));
  await page.screenshot({ path: OUT + "/m4_set.png", fullPage: true });

  // 高级页
  await page.click('.tabbar button[data-tab="raw"]');
  await new Promise(r => setTimeout(r, 800));
  await page.screenshot({ path: OUT + "/m5_raw.png" });

  // 桌面视图
  await page.setViewport({ width: 1180, height: 900, deviceScaleFactor: 1 });
  await page.click('.tabbar button[data-tab="ctrl"]');
  await new Promise(r => setTimeout(r, 4000));
  await page.screenshot({ path: OUT + "/d1_ctrl.png" });

  const stateText = await page.$eval("#dev-state", el => el.textContent);
  console.log("设备状态文案:", stateText);
  console.log("前端错误:", errors.length ? errors.join("\n") : "无");
  await browser.close();
})().catch(e => { console.error("脚本失败:", e.message); process.exit(1); });
