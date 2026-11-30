const mongoose = require("mongoose");

const scanSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },

    originalURL: {
      type: String,
      required: true,
      trim: true,
    },

    normalizedURL: {
      type: String,
      required: true,
    },

    hostname: {
      type: String,
      required: true,
    },

    riskScore: {
      type: Number,
      required: true,
      min: 0,
      max: 100,
    },

    riskLevel: {
      type: String,
      enum: ["LOW", "MEDIUM", "HIGH"],
      required: true,
    },

    verdict: {
      type: String,
      required: true,
    },

    findings: [
      {
        code: String,
        title: String,
        description: String,
        severity: String,
        points: Number,
      },
    ],
  },
  {
    timestamps: true,
  }
);

module.exports = mongoose.model("Scan", scanSchema);