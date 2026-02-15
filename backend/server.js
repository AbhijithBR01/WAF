require("dotenv").config();
const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const { createProxyMiddleware } = require("http-proxy-middleware");
const Log = require("./models/Log");
const Blacklist = require("./models/Blacklist");

const app = express();
app.use(cors());
app.use(express.json());


mongoose
  .connect(process.env.MONGO_URI)
  .then(() => console.log("✅ DB Connected"));

// --- WAF RULES ---
const RULES = [
  { name: "XSS", pattern: /<script.*?>.*?<\/script>/gi },
  {
    name: "SQL Injection",
    pattern: /(SELECT|INSERT|UPDATE|DELETE|UNION|DROP)\s+/gi,
  },
  { name: "Path Traversal", pattern: /(\.\.\/|\.\.\\)/g },
];

// --- WAF MIDDLEWARE ---
const wafEngine = async (req, res, next) => {
  // 1. Check Blacklist (Keep this as await, it's a fast read)
  const isBanned = await Blacklist.findOne({ ip: req.ip });
  if (isBanned) return res.status(403).send("Banned.");

  const dataToInspect =
    req.url + JSON.stringify(req.body) + JSON.stringify(req.query);

  for (let rule of RULES) {
    if (rule.pattern.test(dataToInspect)) {
      // 🔥 OPTIMIZATION: REMOVE 'await' here.
      // This sends the data to the DB and moves to the next line immediately.
      Log.create({
        ip: req.ip,
        method: req.method,
        url: req.url,
        attackType: rule.name,
        payload: dataToInspect,
      }).catch((err) => console.error("Logging failed:", err.message));

      // Respond instantly to the attacker
      return res.status(403).json({ error: `Security Block: ${rule.name}` });
    }
  }
  next();
};
// --- DASHBOARD API ---
app.get("/api/logs", async (req, res) =>
  res.json(await Log.find().sort({ timestamp: -1 })),
);
app.post("/api/blacklist", async (req, res) => {
  try {
    await Blacklist.create(req.body);
    res.sendStatus(201);
  } catch (e) {
    res.status(400).send("Already Banned");
  }
});
// 1. Get all blacklisted IPs
app.get('/api/blacklist', async (req, res) => {
    res.json(await Blacklist.find().sort({ bannedAt: -1 }));
});

// 2. Remove an IP from blacklist (Unban)
app.delete('/api/blacklist/:ip', async (req, res) => {
    await Blacklist.deleteOne({ ip: req.params.ip });
    res.sendStatus(200);
});

// --- PROXY ROUTE ---
app.use(
  "/",
  wafEngine,
  createProxyMiddleware({
    target: process.env.TARGET_URL,
    changeOrigin: true,
  }),
);

app.listen(process.env.PORT, () =>
  console.log(`🛡️ WAF on port ${process.env.PORT}`),
);
