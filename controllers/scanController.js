const Scan = require("../models/Scan");
const analyzeURL = require("../services/urlAnalyzer");
const { explainURLThreat } = require("../services/aiThreatExplainer");
// Create and save a new URL scan
exports.createScan = async (req, res) => {
  try {
    const { url } = req.body;

    if (typeof url !== "string" || !url.trim()) {
      return res.status(400).json({
        success: false,
        message: "Please provide a URL.",
      });
    }

    const result = analyzeURL(url);

    const scan = await Scan.create({
      userId: req.user.id,
      originalURL: url.trim(),
      ...result,
    });

    return res.status(201).json({
      success: true,
      message: "URL analysis completed.",
      scan,
    });
  } catch (error) {
    if (
      error.message.startsWith("Please") ||
      error.message.startsWith("Invalid") ||
      error.message.startsWith("Only") ||
      error.message.startsWith("The URL")
    ) {
      return res.status(400).json({
        success: false,
        message: error.message,
      });
    }

    console.error("Scan error:", error);

    return res.status(500).json({
      success: false,
      message: "Unable to analyze URL.",
    });
  }
};

// Get all scans belonging to the logged-in user
exports.getScans = async (req, res) => {
  try {
    const scans = await Scan.find({
      userId: req.user.id,
    }).sort({ createdAt: -1 });

    return res.status(200).json({
      success: true,
      count: scans.length,
      scans,
    });
  } catch (error) {
    console.error("Get scans error:", error);

    return res.status(500).json({
      success: false,
      message: "Unable to retrieve scans.",
    });
  }
};

// Get one scan by ID
exports.getScanById = async (req, res) => {
  try {
    const scan = await Scan.findOne({
      _id: req.params.id,
      userId: req.user.id,
    });

    if (!scan) {
      return res.status(404).json({
        success: false,
        message: "Scan not found.",
      });
    }

    return res.status(200).json({
      success: true,
      scan,
    });
  } catch (error) {
    return res.status(400).json({
      success: false,
      message: "Invalid scan ID.",
    });
  }
};

// Delete one scan
exports.deleteScan = async (req, res) => {
  try {
    const scan = await Scan.findOneAndDelete({
      _id: req.params.id,
      userId: req.user.id,
    });

    if (!scan) {
      return res.status(404).json({
        success: false,
        message: "Scan not found.",
      });
    }

    return res.status(200).json({
      success: true,
      message: "Scan deleted successfully.",
    });
  } catch (error) {
    console.error("Delete scan error:", error);

    return res.status(500).json({
      success: false,
      message: "Unable to delete scan.",
    });
  }
};


// Generate AI explanation for an existing URL scan
exports.explainScan = async (req, res) => {
  try {
    const { id } = req.params;

    if (!require("mongoose").isValidObjectId(id)) {
      return res.status(400).json({
        success: false,
        message: "Invalid scan ID.",
      });
    }

    // Only allow users to access their own scans
    const scan = await Scan.findOne({
      _id: id,
      userId: req.user.id,
    });

    if (!scan) {
      return res.status(404).json({
        success: false,
        message: "Scan not found.",
      });
    }

    // Generate explanation using Groq AI
    const aiExplanation = await explainURLThreat(scan.toObject());

    return res.status(200).json({
      success: true,
      message: "AI threat explanation generated successfully.",
      aiExplanation,
    });
  } catch (error) {
    console.error("AI explanation error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Unable to generate AI explanation. Please try again.",
    });
  }
};