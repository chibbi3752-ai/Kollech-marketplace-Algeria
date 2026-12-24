// Kollech كلّش — backend v0.1 (zero dependencies, Node >= 18)
// Accounts (scrypt-hashed passwords, bearer tokens), listings, favorites.
// Data persists to data/db.json. For production scale, swap the JSON store
// for Postgres + object storage for photos; the API shape stays the same.
"use strict";
const http = require("http"), fs = require("fs"), path = require("path");
const crypto = require("crypto");

const PORT = process.env.PORT || 8787;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const DB_FILE = path.join(DATA_DIR, "db.json");
const CATS = ["clothes", "elec", "eserv", "craft", "delivery", "shops", "car", "home", "real"];

const SEED = [
  ["حذاء رياضي أصلي — مقاس 42","clothes",6500,"الجزائر","أمين ستور","👟","جديد، توصيل 58 ولاية، الدفع عند الاستلام."],
  ["عباية وقفطان تقليدي مطرز","clothes",8900,"قسنطينة","دار الأصالة","👗","خياطة حسب الطلب، كل المقاسات."],
  ["هاتف ذكي 256GB — حالة ممتازة","elec",72000,"وهران","ياسين فون","📱","بطارية 94٪، مع العلبة والشاحن."],
  ["حاسوب محمول للألعاب RTX","elec",185000,"سطيف","TechDZ","💻","16GB RAM، SSD 1TB."],
  ["تصميم شعار وهوية بصرية كاملة","eserv",3000,"عن بُعد","سارة ديزاين","🎨","تسليم 48 ساعة، 3 مقترحات."],
  ["إنشاء متجر إلكتروني لنشاطك","eserv",25000,"عن بُعد","وليد ويب","🛒","متجر + دفع عند الاستلام + تدريب."],
  ["كهربائي منازل — صيانة وتركيب","craft",null,"البليدة","الحاج عمر","⚡","تدخل سريع، أسعار واضحة قبل البدء."],
  ["سبّاك محترف — تسربات وحمامات","craft",null,"عنابة","محمد بلومبيي","🔩","كشف التسرب وإصلاحه في نفس اليوم."],
  ["سيارة عائلية 2020 — صيانة كاملة","car",2850000,"تلمسان","خالد أوتو","🚗","أوراق نظيفة، فحص عند ميكانيكي من اختيارك."],
  ["أريكة زاوية عصرية 6 مقاعد","home",95000,"جيجل","أثاث النور","🛋️","قماش ضد البقع، توصيل وتركيب."],
  ["شقة F3 للكراء قرب الجامعة","real",35000,"بجاية","وكالة الساحل","🏢","طابق ثالث، عقد رسمي. السعر شهريًا."],
  ["جاكيت شتوي دافئ — كل الألوان","clothes",4200,"مستغانم","أمين ستور","🧥","مقاسات S إلى XXL، إرجاع خلال 7 أيام."],
  ["توصيل سريع داخل الولاية — دراجة نارية","delivery",400,"الجزائر","Yassine Express","🛵","توصيل في نفس اليوم، الدفع عند الاستلام."],
  ["توصيل بين الولايات 58 ولاية","delivery",800,"سطيف","DZ Livraison","🚚","طرود ووثائق، استلام من الباب."],
  ["محل هواتف وإكسسوارات — وسط المدينة","shops",null,"سكيكدة","Phone City","🏪","هواتف جديدة ومستعملة، صيانة، إكسسوارات."],
  ["سوبر ماركت الحي — توصيل للمنزل","shops",null,"وهران","سوق البركة","🛒","مواد غذائية وخضر طازجة، توصيل سريع."]
];
const GRADS = ["linear-gradient(145deg,#ffe3ec,#ffc2d4)","linear-gradient(145deg,#dbeafe,#93c5fd)",
  "linear-gradient(145deg,#fef3c7,#fcd34d)","linear-gradient(145deg,#dcfce7,#86efac)",
  "linear-gradient(145deg,#ede9fe,#c4b5fd)","linear-gradient(145deg,#cffafe,#67e8f9)"];

let db;
function loadDb() {
  try { db = JSON.parse(fs.readFileSync(DB_FILE, "utf8")); }
  catch {
    db = { users: [], tokens: [], favorites: [], messages: [], reports: [], nextId: 1, listings: [] };
    for (const [t, c, p, city, s, e, d] of SEED)
      db.listings.push({ id: db.nextId++, t, c, p, city, s, e, d,
        g: GRADS[db.nextId % GRADS.length], img: null, views: 0, ownerId: null, createdAt: Date.now() });
    saveDb();
  }
  db.messages ??= []; db.reports ??= []; db.favorites ??= []; db.tokens ??= [];
  db.transactions ??= []; db.withdrawals ??= []; db.orders ??= [];
  for (const u of db.users) u.balance ??= 0;
  for (const l of db.listings) { l.views ??= 0; l.img ??= null; }
}
function saveDb() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(DB_FILE + ".tmp", JSON.stringify(db));
  fs.renameSync(DB_FILE + ".tmp", DB_FILE);
}
loadDb();

const sha = s => crypto.createHash("sha256").update(s).digest("hex");
function hashPw(pw) {
  const salt = crypto.randomBytes(16).toString("hex");
  return salt + ":" + crypto.scryptSync(pw, salt, 64).toString("hex");
}
function checkPw(pw, stored) {
  const [salt, hash] = stored.split(":");
  const got = crypto.scryptSync(pw, salt, 64);
  return crypto.timingSafeEqual(got, Buffer.from(hash, "hex"));
}
function issueToken(userId) {
  const token = crypto.randomBytes(32).toString("hex");
  db.tokens.push({ hash: sha(token), userId, exp: Date.now() + 30 * 864e5 });
  saveDb(); return token;
}
function authUser(req) {
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || "");
  if (!m) return null;
  const rec = db.tokens.find(t => t.hash === sha(m[1]) && t.exp > Date.now());
  return rec ? db.users.find(u => u.id === rec.userId) || null : null;
}
const publicUser = u => ({ id: u.id, name: u.name, identifier: u.identifier, createdAt: u.createdAt });

// tiny rate limit for auth endpoints: 20 tries / 10 min / IP
const hits = new Map();
function rateLimited(ip) {
  const now = Date.now(), arr = (hits.get(ip) || []).filter(t => now - t < 6e5);
  arr.push(now); hits.set(ip, arr); return arr.length > 20;
}

function send(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Allow-Methods": "GET,POST,PATCH,DELETE,OPTIONS" });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on("data", ch => { size += ch.length; if (size > 2.5e6) reject(new Error("too large")); else chunks.push(ch); });
    req.on("end", () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks)) : {}); }
      catch { reject(new Error("bad json")); } });
    req.on("error", reject);
  });
}
const clean = (v, max) => String(v ?? "").trim().slice(0, max);

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://x"), p = url.pathname;
  try {
    if (req.method === "OPTIONS") return send(res, 204, {});
    if (p === "/api/health") return send(res, 200, { ok: true, app: "kollech", users: db.users.length, listings: db.listings.length });

    if (p === "/api/auth/register" && req.method === "POST") {
      if (rateLimited(req.socket.remoteAddress)) return send(res, 429, { error: "محاولات كثيرة، انتظر قليلًا" });
      const b = await readBody(req);
      const name = clean(b.name, 60), identifier = clean(b.identifier, 80).toLowerCase(), pw = String(b.password || "");
      if (name.length < 2) return send(res, 400, { error: "اكتب اسمك" });
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(identifier) && !/^\+?[0-9]{9,15}$/.test(identifier))
        return send(res, 400, { error: "أدخل بريدًا إلكترونيًا أو رقم هاتف صحيحًا" });
      if (pw.length < 6) return send(res, 400, { error: "كلمة المرور 6 أحرف على الأقل" });
      if (db.users.some(u => u.identifier === identifier)) return send(res, 409, { error: "هذا الحساب موجود، سجّل الدخول" });
      const user = { id: db.nextId++, name, identifier, pw: hashPw(pw), createdAt: Date.now() };
      db.users.push(user); saveDb();
      return send(res, 201, { token: issueToken(user.id), user: publicUser(user) });
    }

    if (p === "/api/auth/login" && req.method === "POST") {
      if (rateLimited(req.socket.remoteAddress)) return send(res, 429, { error: "محاولات كثيرة، انتظر قليلًا" });
      const b = await readBody(req);
      const user = db.users.find(u => u.identifier === clean(b.identifier, 80).toLowerCase());
      if (!user || !checkPw(String(b.password || ""), user.pw))
        return send(res, 401, { error: "بيانات الدخول غير صحيحة" });
      return send(res, 200, { token: issueToken(user.id), user: publicUser(user) });
    }

    if (p === "/api/me" && req.method === "GET") {
      const u = authUser(req); if (!u) return send(res, 401, { error: "سجّل الدخول أولًا" });
      return send(res, 200, { user: publicUser(u),
        myListings: db.listings.filter(l => l.ownerId === u.id).length });
    }

    if (p === "/api/me" && req.method === "PATCH") {
      const u = authUser(req); if (!u) return send(res, 401, { error: "سجّل الدخول أولًا" });
      const b = await readBody(req), name = clean(b.name, 60);
      if (name.length < 2) return send(res, 400, { error: "الاسم قصير جدًا" });
      u.name = name;
      for (const l of db.listings) if (l.ownerId === u.id) l.s = name;
      saveDb(); return send(res, 200, { user: publicUser(u) });
    }

    if (p === "/api/listings" && req.method === "GET") {
      const cat = url.searchParams.get("cat"), q = (url.searchParams.get("q") || "").trim();
      let list = [...db.listings].sort((a, b) => b.createdAt - a.createdAt || b.id - a.id);
      if (cat && cat !== "all") list = list.filter(l => l.c === cat);
      if (q) list = list.filter(l => (l.t + l.s + l.city + l.d).includes(q));
      return send(res, 200, { listings: list.slice(0, 200) });
    }

    if (p === "/api/listings" && req.method === "POST") {
      const u = authUser(req); if (!u) return send(res, 401, { error: "سجّل الدخول لتنشر إعلانًا" });
      const b = await readBody(req);
      const t = clean(b.t, 90), c = clean(b.c, 20);
      if (t.length < 4) return send(res, 400, { error: "عنوان الإعلان قصير جدًا" });
      if (!CATS.includes(c)) return send(res, 400, { error: "اختر تبويبًا صحيحًا" });
      const price = b.p === null || b.p === "" || b.p === undefined ? null : Number(b.p);
      if (price !== null && (!Number.isFinite(price) || price < 0 || price > 1e12))
        return send(res, 400, { error: "سعر غير صحيح" });
      let img = null;
      if (b.img) {
        const m = /^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)$/.exec(String(b.img));
        if (!m || m[2].length > 1.6e6) return send(res, 400, { error: "صورة غير صالحة أو كبيرة جدًا" });
        const ext = m[1] === "jpeg" ? "jpg" : m[1];
        const fname = Date.now() + "-" + crypto.randomBytes(6).toString("hex") + "." + ext;
        fs.mkdirSync(path.join(DATA_DIR, "uploads"), { recursive: true });
        fs.writeFileSync(path.join(DATA_DIR, "uploads", fname), Buffer.from(m[2], "base64"));
        img = "/uploads/" + fname;
      }
      const listing = { id: db.nextId++, t, c, p: price, city: clean(b.city, 40) || "الجزائر",
        s: u.name, e: clean(b.e, 4) || "🛍️", d: clean(b.d, 500) || "إعلان جديد على كلّش.",
        g: GRADS[db.nextId % GRADS.length], img, views: 0, ownerId: u.id, createdAt: Date.now() };
      db.listings.push(listing); saveDb();
      return send(res, 201, { listing });
    }

    const del = /^\/api\/listings\/(\d+)$/.exec(p);
    if (del && req.method === "DELETE") {
      const u = authUser(req); if (!u) return send(res, 401, { error: "سجّل الدخول أولًا" });
      const i = db.listings.findIndex(l => l.id === +del[1]);
      if (i < 0) return send(res, 404, { error: "الإعلان غير موجود" });
      if (db.listings[i].ownerId !== u.id) return send(res, 403, { error: "هذا الإعلان ليس لك" });
      db.listings.splice(i, 1); saveDb();
      return send(res, 200, { ok: true });
    }

    const view = /^\/api\/listings\/(\d+)\/view$/.exec(p);
    if (view && req.method === "POST") {
      const l = db.listings.find(x => x.id === +view[1]);
      if (!l) return send(res, 404, { error: "الإعلان غير موجود" });
      l.views = (l.views || 0) + 1; saveDb();
      return send(res, 200, { views: l.views });
    }

    if (p === "/api/reports" && req.method === "POST") {
      const u = authUser(req); if (!u) return send(res, 401, { error: "سجّل الدخول أولًا" });
      const b = await readBody(req);
      if (!db.listings.some(l => l.id === +b.listingId)) return send(res, 404, { error: "الإعلان غير موجود" });
      db.reports.push({ id: db.nextId++, listingId: +b.listingId, byId: u.id,
        reason: clean(b.reason, 300), createdAt: Date.now(), status: "open" });
      saveDb(); return send(res, 201, { ok: true });
    }

    if (p === "/api/messages" && req.method === "GET") {
      const u = authUser(req); if (!u) return send(res, 401, { error: "سجّل الدخول أولًا" });
      const messages = db.messages
        .filter(m => m.fromId === u.id || m.toId === u.id)
        .sort((a, b) => a.createdAt - b.createdAt)
        .map(m => { const other = db.users.find(x => x.id === (m.fromId === u.id ? m.toId : m.fromId));
          const l = db.listings.find(x => x.id === m.listingId);
          return { ...m, otherName: other ? other.name : "مستخدم",
            listingTitle: l ? l.t : "إعلان محذوف" }; });
      return send(res, 200, { messages });
    }
    if (p === "/api/messages" && req.method === "POST") {
      const u = authUser(req); if (!u) return send(res, 401, { error: "سجّل الدخول لتراسل البائع" });
      const b = await readBody(req), text = clean(b.text, 1000);
      const listing = db.listings.find(l => l.id === +b.listingId);
      if (!listing) return send(res, 404, { error: "الإعلان غير موجود" });
      if (!text) return send(res, 400, { error: "اكتب رسالة أولًا" });
      const toId = b.toId ? +b.toId : listing.ownerId;
      if (!toId || toId === u.id || !db.users.some(x => x.id === toId))
        return send(res, 400, { error: "لا يمكن مراسلة هذا البائع" });
      const inThread = db.messages.some(m => m.listingId === listing.id &&
        ((m.fromId === u.id && m.toId === toId) || (m.fromId === toId && m.toId === u.id)));
      if (toId !== listing.ownerId && !inThread)
        return send(res, 403, { error: "ابدأ المحادثة من صفحة الإعلان" });
      const msg = { id: db.nextId++, listingId: listing.id, fromId: u.id, toId, text, createdAt: Date.now() };
      db.messages.push(msg); saveDb();
      return send(res, 201, { message: msg });
    }

    // Wallet: deposits/withdrawals are SIMULATED until a licensed payment
    // gateway (BaridiMob / Visa acquirer) is connected. In production set
    // SIMULATED_PAYMENTS=false; only gateway webhooks may credit balances.
    // Holding user funds / e-money requires regulatory authorization.
    const walletView = u => ({ balance: u.balance || 0,
      transactions: db.transactions.filter(t => t.userId === u.id),
      withdrawals: db.withdrawals.filter(w => w.userId === u.id) });
    if (p === "/api/wallet" && req.method === "GET") {
      const u = authUser(req); if (!u) return send(res, 401, { error: "سجّل الدخول أولًا" });
      return send(res, 200, walletView(u));
    }
    if (p === "/api/wallet/deposit" && req.method === "POST") {
      const u = authUser(req); if (!u) return send(res, 401, { error: "سجّل الدخول أولًا" });
      if (process.env.SIMULATED_PAYMENTS === "false")
        return send(res, 501, { error: "بوابة الدفع غير مفعّلة بعد" });
      const b = await readBody(req), amount = Math.round(Number(b.amount));
      if (!Number.isFinite(amount) || amount < 100 || amount > 500000)
        return send(res, 400, { error: "مبلغ شحن غير صحيح" });
      if (!["baridimob", "visa"].includes(b.method))
        return send(res, 400, { error: "اختر BaridiMob أو Visa" });
      u.balance = (u.balance || 0) + amount;
      db.transactions.push({ id: db.nextId++, userId: u.id, amount,
        label: "شحن " + (b.method === "visa" ? "Visa" : "BaridiMob") + " (تجريبي)",
        simulated: true, createdAt: Date.now() });
      saveDb(); return send(res, 200, walletView(u));
    }
    if (p === "/api/wallet/withdraw" && req.method === "POST") {
      const u = authUser(req); if (!u) return send(res, 401, { error: "سجّل الدخول أولًا" });
      const b = await readBody(req), amount = Math.round(Number(b.amount));
      const destination = clean(b.destination, 60);
      if (!Number.isFinite(amount) || amount < 500)
        return send(res, 400, { error: "الحد الأدنى للسحب 500 دج" });
      if (destination.length < 6) return send(res, 400, { error: "أدخل رقم حسابك أو BaridiMob" });
      if ((u.balance || 0) < amount) return send(res, 400, { error: "رصيدك لا يكفي" });
      const fee = Math.max(50, Math.round(amount * 0.01)), net = amount - fee;
      u.balance -= amount;
      const wd = { id: db.nextId++, userId: u.id, amount, fee, net, destination,
        status: "pending", createdAt: Date.now() };
      db.withdrawals.push(wd);
      db.transactions.push({ id: db.nextId++, userId: u.id, amount: -amount,
        label: "طلب سحب آلي (عمولة " + fee + " دج)", createdAt: Date.now() });
      saveDb(); return send(res, 201, { withdrawal: wd, fee, net, wallet: walletView(u) });
    }
    if (p === "/api/orders" && req.method === "POST") {
      const u = authUser(req); if (!u) return send(res, 401, { error: "سجّل الدخول أولًا" });
      const b = await readBody(req);
      const listing = db.listings.find(l => l.id === +b.listingId);
      if (!listing) return send(res, 404, { error: "الإعلان غير موجود" });
      if (listing.c !== "eserv") return send(res, 400, { error: "الدفع عبر كلّش مخصص للخدمات الإلكترونية" });
      if (!listing.p) return send(res, 400, { error: "اتفق على السعر مع مقدم الخدمة أولًا" });
      if (listing.ownerId === u.id) return send(res, 400, { error: "هذا إعلانك أنت" });
      if ((u.balance || 0) < listing.p) return send(res, 400, { error: "رصيد المحفظة لا يكفي — اشحن أولًا" });
      u.balance -= listing.p;
      const order = { id: db.nextId++, listingId: listing.id, buyerId: u.id,
        sellerId: listing.ownerId, amount: listing.p, status: "held", createdAt: Date.now() };
      db.orders.push(order);
      db.transactions.push({ id: db.nextId++, userId: u.id, amount: -listing.p,
        label: "دفع محجوز لخدمة: " + listing.t, createdAt: Date.now() });
      saveDb(); return send(res, 201, { order, wallet: walletView(u) });
    }

    if (p === "/api/favorites" && req.method === "GET") {
      const u = authUser(req); if (!u) return send(res, 401, { error: "سجّل الدخول أولًا" });
      return send(res, 200, { ids: db.favorites.filter(f => f.userId === u.id).map(f => f.listingId) });
    }
    const fav = /^\/api\/favorites\/(\d+)$/.exec(p);
    if (fav && req.method === "POST") {
      const u = authUser(req); if (!u) return send(res, 401, { error: "سجّل الدخول أولًا" });
      const id = +fav[1], i = db.favorites.findIndex(f => f.userId === u.id && f.listingId === id);
      if (i >= 0) db.favorites.splice(i, 1); else db.favorites.push({ userId: u.id, listingId: id });
      saveDb();
      return send(res, 200, { favorite: i < 0 });
    }

    if (p.startsWith("/uploads/") && req.method === "GET") {
      const fname = path.basename(p);
      const file = path.join(DATA_DIR, "uploads", fname);
      if (!fs.existsSync(file)) return send(res, 404, { error: "غير موجود" });
      const type = fname.endsWith(".png") ? "image/png" : fname.endsWith(".webp") ? "image/webp" : "image/jpeg";
      res.writeHead(200, { "Content-Type": type, "Cache-Control": "public, max-age=604800" });
      return res.end(fs.readFileSync(file));
    }
    if (p === "/manifest.webmanifest") {
      res.writeHead(200, { "Content-Type": "application/manifest+json; charset=utf-8" });
      return res.end(JSON.stringify({ name: "كلّش Kollech", short_name: "كلّش", start_url: "/",
        display: "standalone", dir: "rtl", lang: "ar", background_color: "#0b3d2e",
        theme_color: "#0b3d2e", icons: [{ src: "/icon.svg", sizes: "any", type: "image/svg+xml" }] }));
    }
    if (p === "/icon.svg") {
      res.writeHead(200, { "Content-Type": "image/svg+xml" });
      return res.end('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><rect width="512" height="512" rx="110" fill="#0b3d2e"/><text x="50%" y="68%" font-size="300" text-anchor="middle">🛍️</text></svg>');
    }
    if (p === "/app-ads.txt") {
      res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
      const ads = [path.join(__dirname, "app-ads.txt"), path.join(__dirname, "public", "app-ads.txt")].find(f => fs.existsSync(f));
      return res.end(fs.readFileSync(ads));
    }
    if (p === "/" || p === "/index.html") {
      const file = [path.join(__dirname, "index.html"), path.join(__dirname, "public", "index.html")].find(f => fs.existsSync(f));
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      return res.end(fs.readFileSync(file));
    }
    return send(res, 404, { error: "غير موجود" });
  } catch (e) {
    return send(res, 400, { error: "طلب غير صالح" });
  }
});
server.listen(PORT, () => console.log("Kollech server: http://localhost:" + PORT));
