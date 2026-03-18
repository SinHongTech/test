const express = require("express");
const router = express.Router();
const pageController = require("../controllers/pageController");

router.get("/", pageController.showHome);
router.get("/upload", pageController.showUploadPage);
router.get("/result/:id", pageController.showResultPage);

module.exports = router;