const axios = require("axios");
const fs = require("fs");
const FormData = require("form-data");

const VT_BASE_URL = "https://www.virustotal.com/api/v3";

const api = axios.create({
  baseURL: VT_BASE_URL,
  headers: {
    "x-apikey": process.env.VT_API_KEY,
  },
  timeout: 30000,
});

function unwrap(payload) {
  return payload?.data ?? payload;
}

async function getFileReportByHash(sha256) {
  try {
    const { data } = await api.get(`/files/${sha256}`);
    return data;
  } catch (err) {
    if (err.response?.status === 404) {
      return null;
    }
    throw err;
  }
}

async function getLargeFileUploadUrl() {
  const { data } = await api.get("/files/upload_url");
  return data?.data || data?.url || data;
}

async function uploadFile(filePath, sizeBytes) {
  const form = new FormData();
  form.append("file", fs.createReadStream(filePath));

  let url = `${VT_BASE_URL}/files`;
  if (sizeBytes > 32 * 1024 * 1024) {
    url = await getLargeFileUploadUrl();
  }

  const { data } = await axios.post(url, form, {
    headers: {
      "x-apikey": process.env.VT_API_KEY,
      ...form.getHeaders(),
    },
    maxBodyLength: Infinity,
    maxContentLength: Infinity,
    timeout: 120000,
  });

  return data;
}

async function getAnalysis(analysisId) {
  const { data } = await api.get(`/analyses/${analysisId}`);
  return data;
}

async function pollAnalysisUntilDone(analysisId) {
  const pollMs = Number(process.env.VT_POLL_MS || 2000);
  const maxPolls = Number(process.env.VT_MAX_POLLS || 12);

  let last = null;

  for (let i = 0; i < maxPolls; i++) {
    last = await getAnalysis(analysisId);

    const analysis = unwrap(last);
    const status = analysis?.attributes?.status;

    if (status === "completed") {
      return last;
    }

    await new Promise((resolve) => setTimeout(resolve, pollMs));
  }

  return last;
}

module.exports = {
  getFileReportByHash,
  uploadFile,
  getAnalysis,
  pollAnalysisUntilDone,
};