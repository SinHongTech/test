const db = require("../db");

exports.showHome = (req, res) => {
  res.redirect("/upload");
};

exports.showUploadPage = (req, res) => {
  res.render("upload", { error: null });
};

exports.showResultPage = async (req, res) => {
  try {
    const [rows] = await db.query("SELECT * FROM scans WHERE id = ?", [
      req.params.id,
    ]);

    if (!rows.length) {
      return res.status(404).send("Scan result not found");
    }

    const scan = rows[0];

    let vtPayload = null;
    try {
      vtPayload = scan.vt_raw_json ? JSON.parse(scan.vt_raw_json) : null;
    } catch {
      vtPayload = null;
    }

    const attributes =
      vtPayload?.data?.attributes || vtPayload?.attributes || {};

    const stats = attributes.last_analysis_stats || {
      malicious: scan.vt_malicious,
      suspicious: scan.vt_suspicious,
      harmless: scan.vt_harmless,
      undetected: scan.vt_undetected,
      timeout: scan.vt_timeout,
      failure: scan.vt_failure,
    };

    const rawResults = attributes.last_analysis_results || {};
    const vendorResults = Object.entries(rawResults).map(([vendor, result]) => ({
      vendor,
      category: result.category || "undetected",
      result: result.result || "",
      method: result.method || "",
      engine_version: result.engine_version || "",
    }));

    const detectedVendors = vendorResults.filter((row) =>
      ["malicious", "suspicious"].includes(row.category)
    );

    res.render("result", {
      scan,
      stats,
      vendorResults: detectedVendors.slice(0, 20),
    });
  } catch (err) {
    res.status(500).send("Failed to load result page: " + err.message);
  }
};