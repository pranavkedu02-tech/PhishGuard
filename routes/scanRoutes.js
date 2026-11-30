
const express = require("express");
const router = express.Router();

const {
  createScan,
  getScans,
  getScanById,
  deleteScan,
  explainScan,
} = require("../controllers/scanController");

const authMiddleware = require("../middleware/authMiddleware");

// All scan routes require authentication
router.use(authMiddleware);

router.post("/", createScan);
router.get("/", getScans);

// AI explanation endpoint
router.post("/:id/explain", explainScan);

router.get("/:id", getScanById);
router.delete("/:id", deleteScan);

module.exports = router;
