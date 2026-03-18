require("dotenv").config();

const express = require("express");
const cors = require("cors");
const morgan = require("morgan");
const path = require("path");
const cookieParser = require("cookie-parser"); // ADD
const db = require("./db");

const healthRoutes = require("./routes/health");
const dbcheckRoutes = require("./routes/dbcheck");
const scansRoutes = require("./routes/scans");
const pageRoutes = require("./routes/pages");
const uploadRoutes = require("./routes/uploads");
const homeRoutes = require("./routes/redirect");
const authRoutes = require("./routes/auth"); // ADD

const app = express();

app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));

app.use(express.static(path.join(__dirname, "public")));
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(morgan("dev"));
app.use(cookieParser()); // ADD

app.use(authRoutes);    // ADD
app.use(pageRoutes);
app.use(uploadRoutes);
app.use(healthRoutes);
app.use(dbcheckRoutes);
app.use(scansRoutes);
app.use(homeRoutes);


db.query("SELECT 1")
  .then(() => console.log("✅ DB connected"))
  .catch((err) => console.error("❌ DB connection failed:", err.message));

const PORT = process.env.PORT || 5000;
app.listen(PORT, "0.0.0.0", () => {
  console.log(`✅ Backend running on port ${PORT}`);
});