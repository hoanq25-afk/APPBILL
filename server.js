
require("dotenv").config();

const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const crypto = require("crypto");

const app = express();
const db = new Database("restaurant.db");

db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code TEXT UNIQUE,
  customer TEXT NOT NULL,
  phone TEXT NOT NULL,
  address TEXT,
  items TEXT NOT NULL,
  total INTEGER NOT NULL,
  payment TEXT NOT NULL,
  status TEXT DEFAULT 'Chờ xác nhận',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS bookings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  customer TEXT NOT NULL,
  phone TEXT NOT NULL,
  date TEXT NOT NULL,
  time TEXT NOT NULL,
  guests INTEGER NOT NULL,
  event TEXT,
  combo TEXT,
  note TEXT,
  status TEXT DEFAULT 'Chờ xác nhận',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS managers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL
);
`);

if (!process.env.SESSION_SECRET ||
    process.env.SESSION_SECRET.length < 32 ||
    !process.env.ADMIN_PASSWORD ||
    process.env.ADMIN_PASSWORD === "CHANGE_TO_A_STRONG_PASSWORD") {
  throw new Error("Hãy cấu hình SESSION_SECRET và ADMIN_PASSWORD trong .env");
}

const managerExists = db.prepare(
  "SELECT id FROM managers WHERE username = ?"
).get(process.env.ADMIN_USER || "manager");

if (!managerExists) {
  const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);
  db.prepare(
    "INSERT INTO managers(username,password) VALUES(?,?)"
  ).run(process.env.ADMIN_USER || "manager", hash);
}

app.disable("x-powered-by");
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      imgSrc: ["'self'", "data:", "https://images.unsplash.com",
        "https://img.vietqr.io"],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"]
    }
  }
}));

app.use(express.json({ limit: "30kb" }));
app.use(express.urlencoded({ extended: false, limit: "30kb" }));

app.use(session({
  name: "fb.sid",
  store: new SQLiteStore({
    db: "sessions.sqlite",
    dir: "."
  }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
    maxAge: 2 * 60 * 60 * 1000
  }
}));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: "draft-7",
  legacyHeaders: false
});

function managerOnly(req, res, next) {
  if (!req.session.managerId) {
    return res.status(401).json({
      error: "Bạn không có quyền truy cập"
    });
  }
  next();
}

function clean(value, max = 200) {
  return String(value || "").trim().slice(0, max);
}

const menu = [
  {
    id: 1, name: "Burger Bò Phô Mai",
    price: 79000, category: "Đồ ăn",
    image: "https://images.unsplash.com/photo-1568901346375-23c9450c58cd?w=700",
    description: "Bò nướng, phô mai và rau tươi"
  },
  {
    id: 2, name: "Pizza Hải Sản",
    price: 159000, category: "Đồ ăn",
    image: "https://images.unsplash.com/photo-1571407970349-bc81e7e96d47?w=700",
    description: "Phô mai, hải sản và sốt đặc biệt"
  },
  {
    id: 3, name: "Gà Rán Giòn",
    price: 89000, category: "Đồ ăn",
    image: "https://images.unsplash.com/photo-1626082927389-6cd097cdc6ec?w=700",
    description: "Gà tươi chiên giòn"
  },
  {
    id: 4, name: "Trà Đào Cam Sả",
    price: 39000, category: "Đồ uống",
    image: "https://images.unsplash.com/photo-1556679343-c7306c1976bc?w=700",
    description: "Trà trái cây tươi mát"
  },
  {
    id: 5, name: "Cà Phê Sữa",
    price: 35000, category: "Đồ uống",
    image: "https://images.unsplash.com/photo-1461023058943-07fcbe16d735?w=700",
    description: "Cà phê rang xay"
  },
  {
    id: 6, name: "Combo Gia Đình",
    price: 249000, category: "Combo",
    image: "https://images.unsplash.com/photo-1513104890138-7c749659a591?w=700",
    description: "Pizza, gà rán và hai đồ uống"
  },
  {
    id: 7, name: "Combo Cặp Đôi",
    price: 179000, category: "Combo",
    image: "https://images.unsplash.com/photo-1555939594-58d7cb561ad1?w=700",
    description: "Hai món chính và hai nước"
  },
  {
    id: 8, name: "Combo Tiệc 10 Người",
    price: 1490000, category: "Combo",
    image: "https://images.unsplash.com/photo-1511795409834-ef04bbd61622?w=700",
    description: "Thực đơn tiệc dành cho 10 khách"
  }
];

app.get("/api/menu", (req, res) => {
  res.json(menu);
});

app.get("/api/config", (req, res) => {
  res.json({
    bankId: process.env.BANK_ID || "",
    account: process.env.BANK_ACCOUNT || "",
    accountName: process.env.BANK_NAME || ""
  });
});

app.post("/api/orders", (req, res) => {
  const customer = clean(req.body.customer, 100);
  const phone = clean(req.body.phone, 20);
  const address = clean(req.body.address, 300);
  const payment = clean(req.body.payment, 20);
  const items = req.body.items;

  if (!customer || !/^[0-9+() .-]{8,20}$/.test(phone)) {
    return res.status(400).json({ error: "Thông tin khách hàng không hợp lệ" });
  }

  if (!Array.isArray(items) || items.length === 0 || items.length > 30) {
    return res.status(400).json({ error: "Giỏ hàng không hợp lệ" });
  }

  if (!["QR", "COD"].includes(payment)) {
    return res.status(400).json({ error: "Phương thức thanh toán không hợp lệ" });
  }

  let total = 0;
  const verifiedItems = [];

  for (const item of items) {
    const product = menu.find(p => p.id === Number(item.id));
    const quantity = Number(item.quantity);

    if (!product || !Number.isInteger(quantity) ||
        quantity < 1 || quantity > 50) {
      return res.status(400).json({ error: "Sản phẩm không hợp lệ" });
    }

    total += product.price * quantity;
    verifiedItems.push({
      id: product.id,
      name: product.name,
      price: product.price,
      quantity
    });
  }

  // Không tin giá tiền gửi từ trình duyệt.
  const code = "FB" + crypto.randomBytes(5).toString("hex").toUpperCase();

  db.prepare(`
    INSERT INTO orders(code,customer,phone,address,items,total,payment)
    VALUES(?,?,?,?,?,?,?)
  `).run(
    code, customer, phone, address,
    JSON.stringify(verifiedItems), total, payment
  );

  res.status(201).json({
    code,
    total,
    payment,
    message: "Đã tiếp nhận đơn hàng. Vui lòng chờ xác nhận."
  });
});

app.post("/api/bookings", (req, res) => {
  const customer = clean(req.body.customer, 100);
  const phone = clean(req.body.phone, 20);
  const date = clean(req.body.date, 10);
  const time = clean(req.body.time, 10);
  const guests = Number(req.body.guests);

  if (!customer || !/^[0-9+() .-]{8,20}$/.test(phone) ||
      !/^\d{4}-\d{2}-\d{2}$/.test(date) ||
      !/^\d{2}:\d{2}$/.test(time) ||
      !Number.isInteger(guests) || guests < 1 || guests > 500) {
    return res.status(400).json({ error: "Thông tin đặt tiệc không hợp lệ" });
  }

  const event = clean(req.body.event, 100);
  const combo = clean(req.body.combo, 100);
  const note = clean(req.body.note, 500);

  db.prepare(`
    INSERT INTO bookings(customer,phone,date,time,guests,event,combo,note)
    VALUES(?,?,?,?,?,?,?,?)
  `).run(customer, phone, date, time, guests, event, combo, note);

  res.status(201).json({
    message: "Đã gửi yêu cầu đặt tiệc. Nhà hàng sẽ liên hệ xác nhận."
  });
});

app.post("/api/admin/login", loginLimiter, (req, res) => {
  const username = clean(req.body.username, 80);
  const password = String(req.body.password || "");

  const manager = db.prepare(
    "SELECT * FROM managers WHERE username = ?"
  ).get(username);

  if (!manager || !bcrypt.compareSync(password, manager.password)) {
    return res.status(401).json({ error: "Sai thông tin đăng nhập" });
  }

  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: "Lỗi phiên đăng nhập" });

    req.session.managerId = manager.id;
    res.json({ message: "Đăng nhập thành công" });
  });
});

app.post("/api/admin/logout", managerOnly, (req, res) => {
  req.session.destroy(() => {
    res.clearCookie("fb.sid");
    res.json({ message: "Đã đăng xuất" });
  });
});

app.get("/api/admin/me", managerOnly, (req, res) => {
  res.json({ authenticated: true });
});

app.get("/api/admin/dashboard", managerOnly, (req, res) => {
  const revenue = db.prepare(`
    SELECT COALESCE(SUM(total),0) AS total,
           COUNT(*) AS count
    FROM orders
    WHERE status = 'Hoàn thành'
  `).get();

  const orders = db.prepare(`
    SELECT code,customer,phone,total,payment,status,created_at
    FROM orders ORDER BY id DESC LIMIT 100
  `).all();

  const bookings = db.prepare(`
    SELECT * FROM bookings ORDER BY id DESC LIMIT 100
  `).all();

  const daily = db.prepare(`
    SELECT date(created_at) AS day,
           SUM(total) AS revenue,
           COUNT(*) AS orders
    FROM orders
    WHERE status = 'Hoàn thành'
    GROUP BY date(created_at)
    ORDER BY day DESC LIMIT 30
  `).all();

  res.json({ revenue, orders, bookings, daily });
});

app.patch("/api/admin/orders/:id", managerOnly, (req, res) => {
  const allowed = [
    "Chờ xác nhận", "Đang chuẩn bị",
    "Đang giao", "Hoàn thành", "Đã hủy"
  ];

  const status = clean(req.body.status, 30);

  if (!allowed.includes(status)) {
    return res.status(400).json({ error: "Trạng thái không hợp lệ" });
  }

  const result = db.prepare(
    "UPDATE orders SET status=? WHERE id=?"
  ).run(status, Number(req.params.id));

  if (!result.changes) return res.status(404).json({ error: "Không tìm thấy đơn" });

  res.json({ message: "Đã cập nhật" });
});

app.patch("/api/admin/bookings/:id", managerOnly, (req, res) => {
  const status = clean(req.body.status, 30);
  const allowed = ["Chờ xác nhận", "Đã xác nhận", "Hoàn thành", "Đã hủy"];

  if (!allowed.includes(status)) {
    return res.status(400).json({ error: "Trạng thái không hợp lệ" });
  }

  const result = db.prepare(
    "UPDATE bookings SET status=? WHERE id=?"
  ).run(status, Number(req.params.id));

  if (!result.changes) return res.status(404).json({ error: "Không tìm thấy lịch" });

  res.json({ message: "Đã cập nhật" });
});

app.use(express.static(path.join(__dirname, "public")));

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: "Máy chủ xảy ra lỗi" });
});

const port = Number(process.env.PORT) || 3000;
app.listen(port, () => {
  console.log(`F&B website: http://localhost:${port}`);
});
