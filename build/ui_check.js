// Проверка окна программы в настоящем браузере (Chromium): то, что ловит только живой интерфейс.
// Запуск: python3 build/ui_server.py & node build/ui_check.js <порт>
//   • главный экран не пересобирается каждые 2 секунды (меняются только цифры), нажатие не «проваливается»;
//   • выпадающее меню едет за кнопкой при прокрутке или закрывается — не висит в стороне;
//   • «подключён» горит ровно у одного сервера;
//   • журнал подключения есть на экране «Состояние»;
//   • тема: тёмная, светлая и «как в Windows» переключаются в настройках;
//   • на всех экранах и в окнах текст не прилипает к краям, кнопки не налезают друг на друга (ширина 1180, 900 и 720);
//   • в консоли нет ошибок.
const { chromium } = require("playwright");
const fs = require("fs");
const path = require("path");
const port = process.argv[2];
const fails = [];
const ok = (cond, name, detail = "") => { console.log(`${cond ? "[OK]  " : "[FAIL]"} ${name}${detail ? " — " + detail : ""}`); if (!cond) fails.push(name); };

(async () => {
  const browser = await chromium.launch(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : {});
  const page = await browser.newPage({ viewport: { width: 1180, height: 760 } });
  const errors = [];
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  page.on("pageerror", (e) => errors.push(String(e)));
  await page.goto(`http://127.0.0.1:${port}/?t=tok`);
  await page.waitForSelector("#hero .power");
  await page.waitForTimeout(2000);

  // 1. главный экран стоит на месте, пока идут обновления цифр
  const r = await page.evaluate(async () => {
    const hero = document.querySelector("#hero");
    const power0 = hero.querySelector(".power");
    let rebuilt = 0, live = 0;
    new MutationObserver((ms) => ms.forEach((m) => { if (m.target === hero) rebuilt++; })).observe(hero, { childList: true });
    const es = new EventSource(`/api/events?t=tok`);
    es.onmessage = (e) => { try { if (JSON.parse(e.data).event === "live") live++; } catch {} };
    await new Promise((res) => setTimeout(res, 8000));
    es.close();
    return { rebuilt, live, same: hero.querySelector(".power") === power0 };
  });
  ok(r.live >= 2, "Обновления цифр приходят", `событий: ${r.live}`);
  ok(r.rebuilt === 0 && r.same, "Главный экран не пересобирается при обновлении цифр", `пересборок: ${r.rebuilt}`);

  // 2. нажатие, растянутое на обновление цифр, срабатывает
  const box = await page.locator("#hero .power").boundingBox();
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await page.mouse.down();
  await page.waitForTimeout(2600);
  const sent = page.waitForRequest((rq) => rq.url().includes("/api/action"), { timeout: 3000 }).then(() => true).catch(() => false);
  await page.mouse.up();
  ok(await sent, "Нажатие на большую кнопку не теряется между обновлениями");
  await page.waitForTimeout(1500);
  // снова подключить (кнопка выключила VPN)
  await page.locator("#hero .power").click();
  await page.waitForTimeout(2500);

  // 3. «подключён» — у одного сервера
  const cur = await page.locator(".srv.is-current").count();
  ok(cur === 1, "«Подключён» горит у одного сервера", `таких: ${cur}`);

  // 4. меню при прокрутке: едет за кнопкой или закрывается
  await page.locator('[data-menu="sort"]').click();
  await page.waitForTimeout(300);
  const before = await page.evaluate(() => {
    const p = document.querySelector("#popover"), a = document.querySelector('[data-menu="sort"]');
    return p && !p.hidden ? { dy: p.getBoundingClientRect().top - a.getBoundingClientRect().bottom } : null;
  });
  ok(!!before, "Меню открывается");
  await page.evaluate(() => { const m = document.querySelector(".main"); m.scrollTop += 120; m.dispatchEvent(new Event("scroll")); });
  await page.waitForTimeout(300);
  const after = await page.evaluate(() => {
    const p = document.querySelector("#popover"), a = document.querySelector('[data-menu="sort"]');
    if (!p || p.hidden) return { closed: true };
    const pr = p.getBoundingClientRect(), ar = a.getBoundingClientRect();
    // меню у своей кнопки — снизу или сверху (если внизу не помещается)
    return { closed: false, below: Math.round(pr.top - ar.bottom), above: Math.round(ar.top - pr.bottom) };
  });
  const attached = after.closed || (after.below >= 0 && after.below < 14) || (after.above >= 0 && after.above < 14);
  ok(attached, "Меню не «съезжает» при прокрутке", JSON.stringify(after));
  await page.keyboard.press("Escape");
  await page.evaluate(() => { document.querySelector(".main").scrollTop = 0; });

  // 4а. способ (1.28.1 — всплывающий список): «VPN-сервер» и обратно «Авто» — переключается и запоминается
  const pickMethod = async (id) => {
    await page.click('#hero [data-dd="method"]');
    await page.waitForSelector("#popover:not([hidden]) .dd");
    await page.click(`#popover [data-pick="m:${id}"]`);
  };
  await pickMethod("server");
  await page.waitForTimeout(1200);
  const m1 = await page.evaluate(() => [S.method, document.querySelector("#methodNow b").textContent.trim()].join(":"));
  await pickMethod("auto");
  await page.waitForTimeout(1200);
  const m2 = await page.evaluate(() => [S.method, document.querySelector("#methodNow b").textContent.trim()].join(":"));
  ok(m1 === "server:VPN-сервер" && m2 === "auto:Авто", "Способ переключается из списка (VPN-сервер, потом Авто)", `${m1} ${m2}`);
  // 4б. AmneziaWG без конфига: не ошибка, а окно «создать бесплатный WARP или вставить свой»
  await pickMethod("awg");
  await page.waitForSelector(".modal");
  const warpBtn = await page.locator('.modal [data-act="warp_create"]').count();
  const ownBtn = await page.locator(".modal #mOwn").count();
  const awgSel = await page.evaluate(() => S.method);
  ok(warpBtn === 1 && ownBtn === 1 && awgSel !== "awg", "AmneziaWG без конфига: окно с «Создать бесплатный WARP»",
    `${warpBtn} ${ownBtn} ${awgSel}`);
  await page.locator(".modal [data-close]").first().click();
  const routeOk = await page.locator(".route .rt-node").count();
  ok(routeOk >= 2, "Путь трафика на главном экране", `звеньев: ${routeOk}`);

  // 1.31: маршрутизация, подключение и движок — на главном; переключатели — во всплывающем меню «Настройки» у «Автонастройки»
  // (закрыто — их нет на экране, открыто — все на месте)
  const closedSel = await page.evaluate(() => document.querySelectorAll('#hero .tg-grid').length
    + 1 - document.querySelectorAll('#hero [data-dd="route"]').length);
  if (!(await page.evaluate(() => !!document.querySelector("#quickBox")))) await page.click('#hero [data-act="quick_toggle"]');
  await page.waitForSelector("#quickBox .tg-grid");
  const homeSel = await page.evaluate(() => ["route", "conn", "engine"].map(d => document.querySelectorAll(`#hero [data-dd="${d}"]`).length).join(""));
  const homeSw = await page.evaluate(() => [
    document.querySelectorAll('#quickBox [data-act="tile_set"][data-key="multi_enabled"]').length,
    document.querySelectorAll('#quickBox [data-act="home_autopilot"]').length].join(""));
  const multiBefore = await page.evaluate(() => S.settings.multi_enabled);
  await page.click('#quickBox [data-act="tile_set"][data-key="multi_enabled"]');
  await page.waitForTimeout(500);
  const multiAfter = await page.evaluate(() => S.settings.multi_enabled);
  await page.click('#quickBox [data-act="tile_set"][data-key="multi_enabled"]');
  await page.waitForTimeout(400);
  await page.click('#quickBox [data-act="home_autopilot"]');
  await page.waitForTimeout(700);
  const apMethod = await page.evaluate(() => S.method);
  await page.click('#quickBox [data-act="home_autopilot"]');
  await page.waitForTimeout(700);
  const apBack = await page.evaluate(() => S.method);
  ok(homeSel === "111" && homeSw === "11" && multiBefore !== multiAfter && apMethod === "server" && apBack === "auto",
    "Главный экран: Маршрутизация, Подключение, Движок, Мультисервер и Автопереход", `${homeSel} ${homeSw} ${multiBefore}→${multiAfter} ${apMethod}→${apBack}`);
  await page.keyboard.press("Escape");
  await page.locator('.rail-btn[data-nav="more"]:visible, #moreBtn:visible').first().click();
  await page.waitForSelector('[data-dd="route"]');
  ok(await page.locator('[data-dd="conn"]').count() === 1 && await page.locator('[data-dd="engine"]').count() === 1,
    "Маршрутизация, подключение и движок — и в «Дополнительно»");

  // 4в. «Семья»: кнопка на главном, приглашение с QR, настройка устройства → посылка
  await page.locator("#backBtn").click();
  await page.locator('.rail-btn[data-nav="family"]:visible, #familyBtn:visible').first().click();
  await page.waitForSelector("#famPage");
  await page.locator('[data-act="fam_invite"]').click();
  await page.fill("#mFamMe", "Сын");
  await page.fill("#mFamDev", "Мама — телефон");
  await page.locator("#mOk").click();
  await page.waitForSelector("#mFamText");
  const inv = await page.inputValue("#mFamText");
  const qrOk = await page.locator(".modal .qr-img svg").count();
  ok(inv.startsWith("vedomyj-family://i/") && qrOk === 1, "Семья: приглашение текстом и QR-кодом", inv.slice(0, 24));
  await page.locator(".modal [data-close]").first().click();
  await page.waitForSelector('[data-act="fam_device"]');
  await page.locator('[data-act="fam_device"]').first().click();
  await page.fill("#mFamSubUrl", "https://example.com/sub/abc");
  await page.locator("#mOk").click();
  await page.waitForSelector("#mFamText");
  const pkt = await page.inputValue("#mFamText");
  ok(pkt.startsWith("vedomyj-family://p/") && !pkt.includes("example.com"), "Семья: посылка зашифрована", pkt.slice(0, 24));
  await page.locator(".modal [data-close]").first().click();
  await page.locator("#backBtn").click();

  // 5. журнал подключения на экране «Состояние»
  await page.locator('[data-nav="status"]').first().click();
  await page.waitForSelector("#stJournal");
  await page.locator("#stJournal summary").click();
  const jl = await page.locator("#journalBox li").count();
  ok(jl >= 1, "Журнал подключения на экране «Состояние»", `записей: ${jl}`);

  // 5а. тема: тёмная, светлая и «как в Windows» (следует за темой системы на лету)
  await page.evaluate(() => go("settings"));
  await page.waitForSelector('[data-theme-set="auto"]');
  const themeOf = () => page.evaluate(() => document.documentElement.dataset.theme);
  await page.click('[data-theme-set="light"]');
  const thLight = await themeOf();
  await page.emulateMedia({ colorScheme: "light" });
  await page.click('[data-theme-set="auto"]');
  const thAutoL = await themeOf();
  await page.emulateMedia({ colorScheme: "dark" });
  await page.waitForTimeout(200);
  const thAutoD = await themeOf();
  const autoChecked = await page.getAttribute('[data-theme-set="auto"]', "aria-checked");
  await page.click('[data-theme-set="dark"]');
  const thDark = await themeOf();
  ok(thLight === "light" && thAutoL === "light" && thAutoD === "dark" && autoChecked === "true" && thDark === "dark",
    "Тема: тёмная, светлая и «как в Windows» переключаются в настройках", `${thLight} ${thAutoL} ${thAutoD} ${autoChecked} ${thDark}`);
  await page.evaluate(() => go("home"));

  // 5б. 1.28.1: «Способ» — одна кнопка, список всплывает прямо под ней; движок — в списке «Движок»
  await page.waitForSelector('#hero [data-dd="method"]');
  await page.click('#hero [data-dd="method"]');
  await page.waitForSelector("#popover:not([hidden]) .dd");
  const mPop = await page.evaluate(() => {
    const a = document.querySelector('#hero [data-dd="method"]').getBoundingClientRect();
    const p = document.querySelector("#popover").getBoundingClientRect();
    return { names: [...document.querySelectorAll("#popover .dd-item .dd-label")].map((e) => e.firstChild.textContent.trim()).join(","),
      notes: document.querySelectorAll("#popover .dd-item .dd-label small").length,
      gap: Math.min(...[p.top - a.bottom, a.top - p.bottom].filter((g) => g >= 0).map(Math.round), 999),  // под кнопкой или над ней
      left: Math.round(p.left - a.left) };
  });
  await page.keyboard.press("Escape");
  await page.mouse.click(5, 5);
  await page.waitForTimeout(150);
  ok(mPop.names === "Авто,VPN-сервер,AmneziaWG,Zapret,ByeDPI,WARP" && mPop.notes === 6 && mPop.gap >= 0 && mPop.gap <= 12
    && Math.abs(mPop.left) <= 2,
    "«Способ»: список Авто / VPN-сервер / AmneziaWG / Zapret / ByeDPI с пояснениями, всплывает прямо у кнопки", JSON.stringify(mPop));
  await page.click('#hero [data-dd="engine"]');
  await page.click('#popover [data-pick="xray"]');
  await page.waitForTimeout(600);
  const engPick = await page.evaluate(() => S.engine && S.engine.pick);
  await page.click('#hero [data-dd="engine"]');
  await page.click('#popover [data-pick="auto"]');
  await page.waitForTimeout(400);
  ok(engPick === "xray", "Движок выбирается в списке «Движок» на главном", engPick);

  // одна карточка; «Настройки» — окно, как «Что не работает?», переключатели — плитками по две в ряд
  if (!(await page.evaluate(() => !!document.querySelector("#quickBox")))) await page.click('#hero [data-act="quick_toggle"]');
  await page.waitForSelector("#quickBox .tg-grid");
  const col = await page.evaluate(() => {
    const m = document.querySelector(".quick-modal");
    const tiles = [...document.querySelectorAll("#quickBox .tg-grid .tg-row:not(.tg-wide)")].map((e) => Math.round(e.getBoundingClientRect().left));
    const first = [...document.querySelectorAll("#quickBox .tg-row")].slice(0, 2).map((e) => Math.round(e.getBoundingClientRect().top));
    return { inside: !!m && !!m.closest("#overlay") && first[0] === first[1], below: !document.querySelector("#hero .tg-grid"),
      dpi: document.querySelectorAll('#quickBox .tg-dd[data-dd="dpi"]').length,  // на Linux ускорения нет — стрелка неактивна
      cols: new Set(tiles).size, tiles: tiles.length, cards: document.querySelectorAll("#hero .con-card").length };
  });
  await page.keyboard.press("Escape");
  await page.click('[data-dd="auto_scope"]');
  await page.waitForSelector("#popover:not([hidden]) .dd");
  const scopeItems = await page.$$eval("#popover .dd-item", (els) => els.map((e) => e.textContent.trim()));
  await page.keyboard.press("Escape");
  await page.mouse.click(5, 5);
  await page.waitForTimeout(150);
  ok(closedSel === 0 && col.inside && col.below && col.cols === 2 && col.tiles === 6 && col.cards === 1 && col.dpi === 1
    && scopeItems.length >= 2 && /Во всех подписках/.test(scopeItems[0]),
    "Главный экран проще: три списка на виду, переключатели — в окне «Настройки», ускорение и защита — одной строкой, плитки по две в ряд; «Автонастройка ▾» — выбор подписки",
    `${closedSel} ${JSON.stringify(col)} | ${scopeItems.join(" / ")}`);
  // окно уже (масштаб Windows, размер окна): ничего не уменьшается целиком, текст того же размера, списки — у кнопок
  const font = () => page.evaluate(() => [getComputedStyle(document.querySelector(".con-main .hero-state")).fontSize,
    document.documentElement.style.zoom || "", document.documentElement.classList.contains("fit")].join("|"));
  const wide = await font();
  await page.setViewportSize({ width: 900, height: 700 });
  await page.waitForTimeout(300);
  const narrow = await font();
  await page.click('#hero [data-dd="route"]');
  await page.waitForSelector("#popover:not([hidden])");
  const rgap = await page.evaluate(() => Math.round(document.querySelector("#popover").getBoundingClientRect().top
    - document.querySelector('#hero [data-dd="route"]').getBoundingClientRect().bottom));
  await page.keyboard.press("Escape");
  await page.mouse.click(5, 5);
  await page.setViewportSize({ width: 1180, height: 760 });
  await page.waitForTimeout(300);
  ok(wide === narrow && wide.endsWith("|false") && rgap >= 0 && rgap <= 12,
    "Узкое окно: текст того же размера, окно не уменьшается целиком, список открывается у своей кнопки", `${wide} / ${narrow} / ${rgap}`);

  // 1.34.3: кнопка «Компактный вид» у EN — только когда программа умеет менять размер окна (Windows)
  const sz0 = await page.evaluate(() => $("#sizeBtn").hidden);
  await page.evaluate(() => { S.window_ctl = true; renderSizeBtn(); });
  const szWide = await page.evaluate(() => [$("#sizeBtn").hidden, $("#sizeBtn").title]);
  await page.setViewportSize({ width: 520, height: 760 });
  await page.waitForTimeout(300);
  const szNarrow = await page.evaluate(() => [$("#sizeBtn").hidden, $("#sizeBtn").title,
    Math.round($("#langBtn").getBoundingClientRect().left - $("#sizeBtn").getBoundingClientRect().right)]);
  await page.setViewportSize({ width: 1180, height: 760 });
  await page.waitForTimeout(300);
  await page.evaluate(() => { S.window_ctl = false; renderSizeBtn(); });
  ok(sz0 && !szWide[0] && /Компактный/.test(szWide[1]) && !szNarrow[0] && /Широкий/.test(szNarrow[1]) && szNarrow[2] >= 4,
    "Кнопка «Компактный вид» у EN: в широком окне — сжать, в узком — развернуть", `${sz0} ${szWide} / ${szNarrow}`);

  // 5в. «Не работает» — кнопка внизу карточки; «Белые списки» — переключатель в панели
  if (!(await page.evaluate(() => !!document.querySelector("#quickBox")))) await page.click('#hero [data-act="quick_toggle"]');
  await page.waitForSelector("#quickBox .tg-grid");
  // 1.34: на ПК плитка «Белые списки» видна, только когда списки замечены (или включены вручную)
  const nwBox = await page.evaluate(() => [document.querySelectorAll('.con-foot [data-act="nw_open"]').length,
    document.querySelectorAll('#quickBox [data-act="wl_toggle"][role="switch"]').length]);
  await page.evaluate(() => { S.wl = Object.assign({}, S.wl, { auto: true }); const b = document.querySelector("#quickBox"); if (b) b._html = ""; drawQuick(); });
  await page.waitForSelector('#quickBox [data-act="wl_toggle"]');
  await page.click('#quickBox [data-act="wl_toggle"]');
  await page.waitForTimeout(900);
  const wlOn = await page.getAttribute('#quickBox [data-act="wl_toggle"]', "aria-checked");
  const wlSet = await page.evaluate(() => !!(S.wl && S.wl.manual));
  await page.click('#quickBox [data-act="wl_toggle"]');
  await page.waitForTimeout(900);
  const wlOff = await page.evaluate(() => !(S.wl && S.wl.manual));
  const wlGone = await page.evaluate(() => document.querySelectorAll('#quickBox [data-act="wl_toggle"]').length === 0);
  await page.keyboard.press("Escape");
  ok(nwBox.join("") === "10" && wlOn === "true" && wlSet && wlOff && wlGone,
    "«Не работает» внизу карточки; «Белые списки» — в панели, только когда замечены или включены вручную",
    `${nwBox} ${wlOn} ${wlSet} ${wlOff} ${wlGone}`);
  await page.click('[data-act="nw_open"]');
  await page.waitForSelector("#nwBox [data-nwsel]");
  await page.click('#nwBox [data-nwsel="Telegram"]');
  await page.click("#nwGo");
  await page.waitForSelector("#nwRes .nw-res:not(.busy)", { timeout: 60000 });
  const nwText = await page.textContent("#nwRes");
  await page.click('#nwBox [data-nwtab="site"]');
  const nwSite = await page.locator("#nwSite").count();
  await page.locator("#nwBox [data-close]").first().click();
  ok(/Telegram/.test(nwText) && nwSite === 1, "«Не работает»: сервис проверяется всеми путями, есть вкладка «Сайт»", nwText.slice(0, 90));

  // 5г. 1.31: рекламы нет нигде — ни в «Дополнительно», ни в функциях, ни на главном; защита при обрыве — в панели
  const adsLeft = await page.evaluate(() => {
    go("more");
    const more = document.querySelector("#page").textContent;
    go("features");
    const feat = document.querySelector("#page").textContent;
    go("home");
    return [/реклам/i.test(more), /реклам/i.test(feat), /реклам/i.test(document.querySelector("#hero").textContent)].join("");
  });
  if (!(await page.evaluate(() => !!document.querySelector("#quickBox")))) await page.click('#hero [data-act="quick_toggle"]');
  await page.waitForSelector("#quickBox .tg-grid");
  await page.click('#quickBox [data-act="tile_kill"]');
  await page.waitForTimeout(700);
  const killOn = await page.evaluate(() => !!S.settings.kill_switch);
  await page.click('#quickBox [data-act="tile_kill"]');
  await page.waitForTimeout(700);
  const killOff = await page.evaluate(() => !!S.settings.kill_switch);
  await page.keyboard.press("Escape");
  await page.waitForTimeout(200);
  const qpClosed = await page.evaluate(() => !document.querySelector("#quickBox"));
  ok(adsLeft === "falsefalsefalse" && killOn && !killOff && qpClosed, "Рекламы в окне нет; «Защита при обрыве VPN» включается в окне «Настройки», окно закрывается Esc",
    `${adsLeft} ${killOn} ${killOff} ${qpClosed}`);

  // 5г2. 1.31.1: линия «Пути трафика» при подключении — тонкая (класс не путается с плашкой задачи .busy);
  // окно «Что не работает?» не прыгает при переключении вкладок; выбранное в списке не наезжает на пояснение
  const lineH = await page.evaluate(() => {
    const real = S.conn_busy;
    S.conn_busy = { title: "x" };
    renderHero();
    const hs = [...document.querySelectorAll("#hero .rt-line")].map((e) => Math.round(e.getBoundingClientRect().height));
    S.conn_busy = real;
    renderHero();
    return hs;
  });
  await page.click('[data-act="nw_open"]');
  await page.waitForSelector(".nw-modal .seg button");
  const nwPos = [];
  for (const i of [0, 1, 2, 0]) {
    await page.locator(".nw-modal .seg button").nth(i).click();
    await page.waitForTimeout(150);
    nwPos.push(await page.evaluate(() => { const r = document.querySelector(".nw-modal").getBoundingClientRect(); return Math.round(r.top) + ":" + Math.round(r.height); }));
  }
  await page.keyboard.press("Escape");
  const ddOverlap = await page.evaluate(() => [...document.querySelectorAll('.dd-btn[data-dd="route"], .dd-btn[data-dd="conn"], .dd-btn[data-dd="engine"]')].filter((b) => {
    const v = b.querySelector("b"), n = b.querySelector(":scope > span");
    return v && n && n.offsetWidth && v.getBoundingClientRect().right > n.getBoundingClientRect().left + 1;
  }).length);
  ok(lineH.length && lineH.every((h) => h <= 3) && new Set(nwPos).size === 1 && ddOverlap === 0,
    "Линии пути при подключении тонкие, окно «Что не работает?» не прыгает, списки без наложения", `${lineH} | ${nwPos} | ${ddOverlap}`);

  // 5д. WARP во встроенном ядре: «Через VPN и WARP» в выборе маршрута, «Запасной WARP» в профессиональных
  await page.evaluate(() => go("routes"));
  await page.waitForTimeout(400);
  const warpOpt = await page.$$eval('#siteRouteVia option[value="warp"]', (els) => els.length);
  await page.evaluate(() => go("pro"));
  await page.waitForTimeout(300);
  const warpSw = await page.$('[data-pset="warp_fallback"]');
  ok(warpOpt >= 1 && !!warpSw, "WARP: «Через VPN и WARP» в маршрутах, «Запасной WARP» в профессиональных", `${warpOpt} ${!!warpSw}`);
  await page.evaluate(() => go("home"));
  // 5е. «Семья»: посылки доставляются сами — переключатель на месте
  await page.evaluate(() => go("family"));
  await page.waitForTimeout(400);
  const famSw = await page.$eval('#famMail [data-act="fam_dht"]', (el) => el.getAttribute("aria-checked")).catch(() => "");
  ok(famSw === "true", "Семья: «Посылки доставляются сами» включено по умолчанию", famSw);
  await page.evaluate(() => go("home"));

  // 5ж. DNS-туннель (эксперимент): выключен по умолчанию; включили — у своего сервера кнопка, окно с записями домена
  await page.evaluate(() => go("pro"));
  await page.waitForTimeout(300);
  const xSw0 = await page.$eval('[data-pset="exp_xdns"]', (el) => el.getAttribute("aria-checked")).catch(() => "");
  await page.evaluate(() => go("vps"));  // 1.36: свой сервер — своя страница в «Ещё»
  await page.waitForTimeout(600);
  const xBtn0 = await page.locator("[data-vxdns]").count();
  await page.evaluate(() => go("pro"));
  await page.waitForTimeout(300);
  await page.click('[data-pset="exp_xdns"]');
  await page.waitForTimeout(800);
  await page.evaluate(() => go("vps"));  // 1.36: свой сервер — своя страница в «Ещё»
  await page.waitForSelector("[data-vxdns]", { timeout: 10000 }).catch(() => null);
  const xBtn1 = await page.locator("[data-vxdns]").count();
  let recs = "";
  if (xBtn1) {
    await page.click("[data-vxdns]");
    await page.waitForSelector("#xDom");
    await page.fill("#xDom", "Example.RU");
    await page.waitForTimeout(200);
    recs = (await page.textContent("#xRecs")).replace(/\s+/g, " ");
    await page.locator(".modal [data-close]").first().click();
  }
  await page.evaluate(() => go("pro"));
  await page.waitForTimeout(300);
  await page.click('[data-pset="exp_xdns"]');
  await page.waitForTimeout(500);
  await page.evaluate(() => go("home"));
  // 1.39.3: все способы — в списке своего сервера всегда (кнопка сама включает эксперимент)
  ok(xSw0 === "false" && xBtn0 >= 1 && xBtn1 >= 1 && /tns\.example\.ru/.test(recs) && /t\.example\.ru/.test(recs) && /203\.0\.113\.10/.test(recs),
    "DNS-туннель: в списке способов своего сервера, записи для регистратора с адресом сервера",
    `${xSw0} ${xBtn0} ${xBtn1} ${recs.slice(0, 90)}`);

  // 5з. свой протокол (эксперимент): выключен по умолчанию; включили — кнопка у своего сервера
  await page.evaluate(() => go("pro"));
  await page.waitForTimeout(300);
  const pSw0 = await page.$eval('[data-pset="exp_proto"]', (el) => el.getAttribute("aria-checked")).catch(() => "");
  await page.click('[data-pset="exp_proto"]');
  await page.waitForTimeout(800);
  await page.evaluate(() => go("vps"));  // 1.36: свой сервер — своя страница в «Ещё»
  await page.waitForSelector("[data-vproto]", { timeout: 10000 }).catch(() => null);
  const pBtn = await page.locator("[data-vproto]").count();
  const pTxt = pBtn ? (await page.textContent("[data-vproto]")).trim() : "";
  await page.evaluate(() => go("pro"));
  await page.waitForTimeout(300);
  await page.click('[data-pset="exp_proto"]');
  await page.waitForTimeout(500);
  await page.evaluate(() => go("home"));
  ok(pSw0 === "false" && pBtn >= 1 && /Установить|Переустановить/.test(pTxt),
    "Свой протокол: в списке способов своего сервера, кнопка «Установить»", `${pSw0} ${pBtn} ${pTxt}`);

  // 6. отступы: все экраны и главные окна на трёх ширинах окна
  const audit = fs.readFileSync(path.join(__dirname, "layout_audit.js"), "utf8");
  const PAGES = ["home", "status", "more", "features", "zapret", "byedpi", "services", "routes", "traffic", "updates", "settings",
    "log", "tips", "manual", "share", "vps", "errors", "family", "pro"];
  const MODALS = ["modalAddSub()", "modalAddServer()", "modalAwgStart()", "modalFamInvite()", "modalVps()", "modalNotWorking()"];
  const tight = [];
  for (const [w, h] of [[1180, 760], [900, 700], [720, 640]]) {
    await page.setViewportSize({ width: w, height: h });
    await page.evaluate(audit);
    for (const name of PAGES) {
      await page.evaluate((n) => go(n), name);
      await page.waitForTimeout(350);
      for (const [kind, d] of await page.evaluate("__audit()")) tight.push(`${w}/${name}: ${kind} ${d}`);
    }
    await page.evaluate(() => go("home"));
    for (const m of MODALS) {
      await page.evaluate(m);
      await page.waitForTimeout(350);
      for (const [kind, d] of await page.evaluate("__audit()")) tight.push(`${w}/${m}: ${kind} ${d}`);
      await page.evaluate(() => closeModal());
      await page.waitForTimeout(150);
    }
  }
  ok(tight.length === 0, "Отступы: текст и кнопки не прилипают к краям и друг к другу", tight.slice(0, 6).join(" | "));

  // 1.32: ускорение — главный способ (Zapret / ByeDPI / WARP / выкл.) и галочка «Переключаться при неудаче»
  await page.evaluate(() => go("home"));
  const accel = await page.evaluate(() => {
    const keep = JSON.stringify(S.dpi);
    S.dpi = Object.assign({}, S.dpi, { supported: true, main: "warp", fallback: true });
    const holder = document.createElement("div");
    holder.innerHTML = dpiComboBtn();
    document.body.appendChild(holder);
    const btn = holder.querySelector("[data-dd=dpi]");
    const label = btn.querySelector("b").textContent;
    dpiDropdown(btn);
    const pop = document.querySelector("#popover");
    const res = {
      label,
      head: (pop.querySelector(".dd-head") || {}).textContent || "",
      items: [...pop.querySelectorAll(".dd-item[role=option]")].map(x => x.dataset.pick).join(","),
      sel: (pop.querySelector(".dd-item.is-sel") || { dataset: {} }).dataset.pick,
      check: (pop.querySelector(".dd-checkrow") || { getAttribute: () => "" }).getAttribute("aria-checked"),
      mark: !!pop.querySelector(".dd-check.on svg"),
      oldWords: /запасн/i.test(pop.textContent),
    };
    closeMenu();
    holder.remove();
    S.dpi = JSON.parse(keep);
    return res;
  });
  ok(accel.label === "WARP" && accel.items === "zapret,byedpi,warp,off" && accel.sel === "warp" && accel.check === "true"
    && accel.mark && !accel.oldWords && /Главный/.test(accel.head),
    "Ускорение: главный способ (Zapret / ByeDPI / WARP / выкл.) и галочка «Переключаться при неудаче»", JSON.stringify(accel));

  ok(errors.length === 0, "В консоли нет ошибок", errors.slice(0, 3).join(" | "));
  await browser.close();
  process.exit(fails.length ? 1 : 0);
})().catch((e) => { console.log("[FAIL] " + e); process.exit(1); });
