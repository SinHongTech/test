const express = require("express");
const db = require("../db");

const router = express.Router();

router.get("/", async (req, res) => {
  const [rows] = await db.query("SELECT NOW() AS now");
  res.json({ ok: true, now: rows[0].now });
});

module.exports = router;