const db = require("../db");
const { computeHashes } = require("../services/hashService");
const vt = require("../services/virusTotalService");

exports.uploadAndScan = async (req, res) => {
  try {
    if (!req.file) {
      return res.status(400).render("upload", {
        error: "Please choose a file first.",
      });
    }

    const originalFilename = req.file.originalname;
    const storedFilename = req.file.filename;
    const storedPath = req.file.path;
    const mimeType = req.file.mimetype;
    const sizeBytes = req.file.size;

    const { md5, sha256 } = await computeHashes(storedPath);

    let report = await vt.getFileReportByHash(sha256);
    let analysisId = null;
    let vtStatus = report ? "completed" : "queued";

    if (!report) {
      const uploadResponse = await vt.uploadFile(storedPath, sizeBytes);
      analysisId = uploadResponse?.data?.id || uploadResponse?.id || null;

      if (analysisId) {
        const analysisResponse = await vt.pollAnalysisUntilDone(analysisId);
        const analysisObj = analysisResponse?.data || analysisResponse;
        vtStatus = analysisObj?.attributes?.status || "queued";

        if (vtStatus === "completed") {
          report = await vt.getFileReportByHash(sha256);
        }
      }
    }

    const attributes = report?.data?.attributes || {};
    const stats = attributes.last_analysis_stats || {};

    const [result] = await db.query(
      `
      INSERT INTO scans (
        original_filename,
        stored_filename,
        stored_path,
        mime_type,
        size_bytes,
        sha256,
        md5,
        vt_analysis_id,
        vt_status,
        vt_malicious,
        vt_suspicious,
        vt_harmless,
        vt_undetected,
        vt_timeout,
        vt_failure,
        vt_raw_json,
        scanned_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `,
      [
        originalFilename,
        storedFilename,
        storedPath,
        mimeType,
        sizeBytes,
        sha256,
        md5,
        analysisId,
        vtStatus,
        stats.malicious || 0,
        stats.suspicious || 0,
        stats.harmless || 0,
        stats.undetected || 0,
        stats.timeout || 0,
        stats.failure || 0,
        report ? JSON.stringify(report) : null,
        vtStatus === "completed" ? new Date() : null,
      ]
    );

    res.redirect(`/result/${result.insertId}`);
  } catch (err) {
    console.error("Upload/scan error:", err.response?.data || err.message);

    res.status(500).render("upload", {
      error:
        err.response?.data?.error?.message ||
        err.message ||
        "Upload and scan failed.",
    });
  }
};