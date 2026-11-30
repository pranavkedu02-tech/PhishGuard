
require("dotenv").config();
const scanRoutes = require("./routes/scanRoutes");
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");

const connectDB = require("./config/db");
const authRoutes = require("./routes/authRoutes");

const app = express();

app.use(helmet());
app.use(cors());
app.use(express.json({ limit: "10kb" }));
app.use("/api/scans", scanRoutes);

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: {
    success: false,
    message: "Too many authentication requests. Please try again later.",
  },
});

app.get("/", (req, res) => {
  res.json({
    success: true,
    message: "PhishGuard API is running.",
  });
});

app.use("/api/auth", authLimiter, authRoutes);

const PORT = process.env.PORT || 5000;

const startServer = async () => {
  if (!process.env.JWT_SECRET || !process.env.MONGODB_URI) {
    console.error("Missing MONGODB_URI or JWT_SECRET in .env");
    process.exit(1);
  }

  await connectDB();

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`PhishGuard API running on port ${PORT}`);
  });
};

startServer();
