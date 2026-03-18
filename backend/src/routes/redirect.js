const express = require('express');
const router = express.Router();
const multer = require('multer');
const axios = require('axios');
const crypto = require('crypto');
const FormData = require('form-data');
const pool = require('../db'); // ✅ add this
const { authMiddleware, optionalAuth } = require('../middleware/auth');

const upload = multer({ storage: multer.memoryStorage() });

// ── GET / ─────────────────────────────────────────────────────────
router.get('/', optionalAuth, (req, res) => {
  res.render('index');
});

// ── GET /home ─────────────────────────────────────────────────────
router.get('/home', optionalAuth, (req, res) => {
  res.render('home');
});

// ── GET /history ──────────────────────────────────────────────────
router.get('/history', authMiddleware, async (req, res) => {
  try {
    const [scans] = await pool.query(
      `SELECT
        id,
        original_filename,
        mime_type,
        size_bytes,
        sha256,
        md5,
        piknit_analysis_id,
        piknit_status,
        piknit_malicious,
        piknit_suspicious,
        piknit_harmless,
        piknit_undetected,
        piknit_timeout,
        piknit_failure,
        created_at,
        scanned_at
       FROM scans
       WHERE user_id = ?
       ORDER BY created_at DESC`,
      [req.user.user_id]
    );

    res.render('history', {
      scans,
      scan     : null,
      vtApiKey : process.env.VT_API_KEY || ''
    });

  } catch (err) {
    console.error(err);
    res.render('history', {
      scans    : [],
      scan     : null,
      vtApiKey : process.env.VT_API_KEY || ''
    });
  }
});

// ── GET /history/:id ──────────────────────────────────────────────
router.get('/history/:id', authMiddleware, async (req, res) => {
  try {
    const [rows] = await pool.query(
      'SELECT * FROM scans WHERE id = ? AND user_id = ?',
      [req.params.id, req.user.user_id]
    );

    if (rows.length === 0) {
      return res.status(403).render('error', {
        message: 'Scan not found or you do not have permission to view it.'
      });
    }

    res.render('history', { scans: [], scan: rows[0] });

  } catch (err) {
    console.error('Error fetching scan:', err);
    res.status(500).render('error', { message: 'Server error. Please try again.' });
  }
});

// ── POST /result — upload file and scan ───────────────────────────
router.post('/result', optionalAuth, upload.single('file'), async (req, res) => {
  try {
    if (!req.file) return res.redirect('/home');

    console.log('File received:', req.file.originalname, req.file.size);

    const fileHash = crypto.createHash('sha256').update(req.file.buffer).digest('hex');
    console.log('SHA256:', fileHash);

    // Step 1 — check VT cache
    try {
      await axios.get(`https://www.virustotal.com/api/v3/files/${fileHash}`, {
        headers: { 'x-apikey': process.env.VT_API_KEY }
      });
      console.log('File found in VT cache — returning instantly');
      return res.render('result', {
        user       : req.user || null,
        vtApiKey   : String(process.env.VT_API_KEY || ''),
        analysisId : fileHash,
        fileName   : String(req.file.originalname),
        fileSize   : Number(req.file.size),
      });
    } catch (_) {
      console.log('Not cached — uploading to VT...');
    }

    // Step 2 — upload to VT
    let uploadUrl = 'https://www.virustotal.com/api/v3/files';
    if (req.file.size > 32 * 1024 * 1024) {
      const urlRes = await axios.get('https://www.virustotal.com/api/v3/files/upload_url', {
        headers: { 'x-apikey': process.env.VT_API_KEY }
      });
      uploadUrl = urlRes.data.data;
    }

    const fd = new FormData();
    fd.append('file', req.file.buffer, {
      filename    : req.file.originalname,
      contentType : req.file.mimetype,
    });

    const vtRes = await axios.post(uploadUrl, fd, {
      headers: {
        'x-apikey': process.env.VT_API_KEY,
        ...fd.getHeaders()
      },
      maxBodyLength   : Infinity,
      maxContentLength: Infinity,
      timeout         : 300000,
    });

    console.log('VT response status:', vtRes.status);
    console.log('Analysis ID:', vtRes.data?.data?.id);

    return res.render('result', {
      user       : req.user || null,
      vtApiKey   : String(process.env.VT_API_KEY || ''),
      analysisId : String(vtRes.data?.data?.id || ''),
      fileName   : String(req.file.originalname),
      fileSize   : Number(req.file.size),
    });

  } catch (err) {
    console.error('Scan error:', err.message);
    return res.render('result', {
      user       : req.user || null,
      vtApiKey   : String(process.env.VT_API_KEY || ''),
      analysisId : '',
      fileName   : String(req.file?.originalname || ''),
      fileSize   : Number(req.file?.size || 0),
    });
  }
});

// ── POST /scans — save scan to DB ─────────────────────────────────
router.post('/scans', authMiddleware, async (req, res) => {
  const {
    original_filename, stored_filename, stored_path,
    mime_type, size_bytes, sha256, md5,
    piknit_analysis_id, piknit_status,
    piknit_malicious, piknit_suspicious, piknit_harmless,
    piknit_undetected, piknit_timeout, piknit_failure,
    piknit_raw_json
  } = req.body;

  if (!original_filename || !sha256) {
    return res.status(400).json({ error: 'Missing required fields' });
  }

  try {
    const [result] = await pool.query(
      `INSERT INTO scans (
        user_id, original_filename, stored_filename, stored_path,
        mime_type, size_bytes, sha256, md5,
        piknit_analysis_id, piknit_status,
        piknit_malicious, piknit_suspicious, piknit_harmless,
        piknit_undetected, piknit_timeout, piknit_failure,
        piknit_raw_json, scanned_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())`,
      [
        req.user.user_id,
        original_filename,
        stored_filename    || '',
        stored_path        || '',
        mime_type          || '',
        size_bytes         || 0,
        sha256,
        md5                || '',
        piknit_analysis_id || null,
        piknit_status      || 'queued',
        piknit_malicious   || 0,
        piknit_suspicious  || 0,
        piknit_harmless    || 0,
        piknit_undetected  || 0,
        piknit_timeout     || 0,
        piknit_failure     || 0,
        piknit_raw_json    || null
      ]
    );

    return res.status(201).json({ success: true, scan_id: result.insertId });

  } catch (err) {
    console.error('Save scan error:', err.message);
    return res.status(500).json({ error: 'Failed to save scan' });
  }
});

// ── GET /scans — get all user scans ──────────────────────────────
router.get('/scans', authMiddleware, async (req, res) => {
  try {
    const [scans] = await pool.query(
      `SELECT id, original_filename, mime_type, size_bytes, sha256,
        piknit_analysis_id, piknit_status,
        piknit_malicious, piknit_suspicious, piknit_harmless,
        piknit_undetected, created_at, scanned_at
       FROM scans WHERE user_id = ? ORDER BY created_at DESC`,
      [req.user.user_id]
    );
    return res.json({ success: true, scans });
  } catch (err) {
    console.error('Get scans error:', err.message);
    return res.status(500).json({ error: 'Failed to fetch scans' });
  }
});

// ── GET /scans/:id — get single scan ─────────────────────────────
router.get('/scans/:id', authMiddleware, async (req, res) => {
  try {
    const [rows] = await pool.query(
      'SELECT * FROM scans WHERE id = ? AND user_id = ?',
      [req.params.id, req.user.user_id]
    );
    if (rows.length === 0) {
      return res.status(404).json({ error: 'Scan not found' });
    }
    return res.json({ success: true, scan: rows[0] });
  } catch (err) {
    console.error('Get scan error:', err.message);
    return res.status(500).json({ error: 'Failed to fetch scan' });
  }
});

// ── PATCH /scans/:id — update scan after VT finishes ─────────────
router.patch('/scans/:id', authMiddleware, async (req, res) => {
  const {
    piknit_status, piknit_malicious, piknit_suspicious,
    piknit_harmless, piknit_undetected, piknit_timeout,
    piknit_failure, piknit_raw_json
  } = req.body;

  try {
    await pool.query(
      `UPDATE scans SET
        piknit_status=?, piknit_malicious=?, piknit_suspicious=?,
        piknit_harmless=?, piknit_undetected=?, piknit_timeout=?,
        piknit_failure=?, piknit_raw_json=?, scanned_at=NOW()
       WHERE id = ? AND user_id = ?`,
      [
        piknit_status    || 'queued',
        piknit_malicious  || 0, piknit_suspicious || 0,
        piknit_harmless   || 0, piknit_undetected || 0,
        piknit_timeout    || 0, piknit_failure    || 0,
        piknit_raw_json   || null,
        req.params.id, req.user.user_id
      ]
    );
    return res.json({ success: true });
  } catch (err) {
    console.error('Update scan error:', err.message);
    return res.status(500).json({ error: 'Failed to update scan' });
  }
});

module.exports = router;