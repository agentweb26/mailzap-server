require("dotenv").config();
const express = require("express");
const fs = require("fs-extra");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const bodyParser = require("body-parser");
const cors = require("cors");
const nodemailer = require("nodemailer");

const app = express();
const PORT = process.env.PORT || 3000;
const DB_FILE = "./db.json";

// Helpers: DB read/write
const getDB = () => fs.readJsonSync(DB_FILE);
const writeDB = db => fs.writeJsonSync(DB_FILE, db);

// Middleware
app.use(cors({ origin: process.env.CORS_ORIGIN || "*" }));
app.use(bodyParser.json());

// Helper: JWT
function signJWT(payload) {
  return jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: "14d" });
}
function verifyJWT(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith("Bearer ")) return res.status(401).json({ error: "No token" });
  try {
    req.user = jwt.verify(auth.substring(7), process.env.JWT_SECRET);
    next();
  } catch (e) {
    res.status(401).json({ error: "Invalid token" });
  }
}

// Registration
app.post("/api/register", async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(422).json({ error: "Missing fields" });
  const db = getDB();
  if (db.users.find(u => u.email === email)) return res.status(409).json({ error: "Email exists" });

  const password_hash = await bcrypt.hash(password, 12);
  const encryption_key = require("crypto").randomBytes(128).toString("hex");
  const user = {
    email,
    password_hash,
    encryption_key,
    plan: "free",
    gmail_connected: false,
    created_at: new Date(),
    ai_questions_today: 0,
    ai_questions_date: new Date().toISOString().substr(0,10),
    writerback_today: 0,
    writerback_date: new Date().toISOString().substr(0,10),
    captcha_verified: false
  };
  db.users.push(user);
  writeDB(db);

  // Send welcome email
  try {
    const transporter = nodemailer.createTransport({
      service: "gmail",
      auth: { user: process.env.MAIL_FROM, pass: process.env.MAIL_APP_PASSWORD }
    });
    await transporter.sendMail({
      from: `"MailZap" <${process.env.MAIL_FROM}>`,
      to: email,
      subject: "Welcome to MailZap ⚡",
      text: "Welcome to MailZap ⚡ — your inbox is about to get a whole lot cleaner."
    });
  } catch (err) {
    // Ignore error for now
  }

  const token = signJWT({ email, plan: user.plan });
  res.json({ token, userId: email });
});

// Login
app.post("/api/login", async (req, res) => {
  const { email, password } = req.body;
  const db = getDB();
  const user = db.users.find(u => u.email === email);
  if (!user) return res.status(401).json({ error: "User not found" });
  if (!await bcrypt.compare(password, user.password_hash))
    return res.status(401).json({ error: "Invalid password" });

  const token = signJWT({ email, plan: user.plan });
  res.json({ token, userId: email, plan: user.plan });
});

// Auth info
app.get("/api/me", verifyJWT, (req, res) => {
  const db = getDB();
  const user = db.users.find(u => u.email === req.user.email);
  if (!user) return res.status(404).json({ error: "User not found" });
  res.json({
    email: user.email,
    plan: user.plan,
    gmail_connected: user.gmail_connected,
    usage: {
      ai_questions_today: user.ai_questions_today,
      writerback_today: user.writerback_today
    }
  });
});

// Placeholder for other APIs below — expand as needed

app.listen(PORT, () => {
  console.log(`MailZap API listening on port ${PORT}`);
});