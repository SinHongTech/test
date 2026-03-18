// 

const express = require("express");
const db = require("../db");
const router = express.Router();

router.get("/api/scans", async (req, res) => {
  try {
    const [rows] = await db.query(`
      SELECT
        id,
        original_filename,
        vt_status,
        vt_malicious,
        vt_suspicious,
        vt_harmless,
        vt_undetected,
        created_at
      FROM scans
      ORDER BY id DESC
      LIMIT 50
    `);

    res.json({ ok: true, scans: rows });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

router.get("/api/scans/:id", async (req, res) => {
  try {
    const [rows] = await db.query("SELECT * FROM scans WHERE id = ?", [
      req.params.id,
    ]);

    if (!rows.length) {
      return res.status(404).json({ ok: false, error: "Scan not found" });
    }

    res.json({ ok: true, scan: rows[0] });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

module.exports = router;