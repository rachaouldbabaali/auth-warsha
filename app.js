import express from "express";
import mongoose from "mongoose";
import "dotenv/config"; // loads variables from .env into process.env
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken"; // JSON Web Token library
import multer from "multer";  // Middleware for handling multipart/form-data
import path from "path"; // Node.js path module
import { fileURLToPath } from "url";  // To get __dirname in ES modules used to get file path
import fs from "fs";  // Node.js file system module used to create uploads directory
import User from "./models/User.js";
import Product from "./models/Product.js";
import multer from "multer";
import path from "path";
import { fileURLToPath } from "url";
import fs from "fs";
import cors from "cors";



const app = express();

// __dirname equivalent in ES modules
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

//create uploads directory if not exists
const uploadDir = path.join(__dirname, "uploads");
if (!fs.existsSync(uploadDir)) {
  fs.mkdirSync(uploadDir);
}

// Multer setup for file uploads (e.g., profile pictures)
const storage = multer.diskStorage({
  destination: function (req, file, cb) {
    // cb is callback
    cb(null, "uploads/");
  },
  filename: function (req, file, cb) {
    const uniqueSuffix = Date.now() + "-" + Math.round(Math.random() * 1e9);
    cb(null, uniqueSuffix + path.extname(file.originalname));
  },
});

//filter to allow only images
function fileFilter(req, file, cb) {
  if (file.mimetype.startsWith("image/")) {
    cb(null, true);
  } else {
    cb(new Error("Only image files are allowed!"), false);
  }
}

const upload = multer({
  storage: storage,
  fileFilter: fileFilter,
  limits: { fileSize: 50 * 1024 * 1024 }, // 5 MB limit
});

app.use("/uploads", express.static(path.join(__dirname, "uploads")));
app.use(
  cors({
    origin: "*", // allow all origins (OK for dev)
    methods: ["GET", "POST", "PUT", "DELETE"],
    allowedHeaders: ["Content-Type", "Authorization"],
  })
);
// Middleware: parse JSON bodies
app.use(express.json());

// Serve static files from uploads directory
app.use("/uploads", express.static(path.join(__dirname, "uploads")));

// MongoDB connection URI
const mongoURI =
  process.env.MONGODB_URI || "mongodb://localhost:27017/auth-warsha";

// Connect to MongoDB
mongoose
  .connect(mongoURI)
  .then(() => {
    console.log("Connected to MongoDB");
  })
  .catch((err) => {
    console.error("MongoDB connection error:", err);
  });

// -----------------------------
// Authentication middleware
// -----------------------------
// This middleware reads the `Authorization` header (Bearer token),
// verifies the token using `JWT_SECRET` and attaches the `userId` to
// `req.userId` for downstream handlers.
function authenticateToken(req, res, next) {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1]; // Bearer <token>

  if (!token) return res.status(401).json({ message: "Token required" });

  jwt.verify(token, process.env.JWT_SECRET, (err, payload) => {
    if (err)
      return res.status(403).json({ message: "Invalid or expired token" });
    req.userId = payload.id;
    next();
  });
}

// Basic Route
app.get("/", (req, res) => {
  res.json({ message: "Welcome to Auth Warsha API" });
});

// GET all users (protected)
// This route is protected by the `authenticateToken` middleware and
// an additional `requireAdmin` middleware which ensures only users
// with the `admin` role can access the list.

// Middleware: ensure requester is admin
async function requireAdmin(req, res, next) {
  try {
    const requester = await User.findById(req.userId).select("role");
    if (!requester) return res.status(401).json({ message: "User not found" });
    if (requester.role !== "admin")
      return res.status(403).json({ message: "Forbidden: admin only" });
    next();
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
}

// Basic Route
app.get("/", (req, res) => {
  res.json({ message: "Welcome to Auth Warsha API" });
});

// GET all users (protected)
app.get("/users", authenticateToken, requireAdmin, async (req, res) => {
  try {
    const users = await User.find().select("-password");
    res.json(users);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// -----------------------------
// Products
// -----------------------------
app.get("/products", authenticateToken, async (req, res) => {
  try {
    const products = await Product.find();
    res.json(products);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.post("/products", authenticateToken, requireAdmin, async (req, res) => {
  try {
    const { name, description, price } = req.body;
    if (!name || price == null) {
      return res.status(400).json({ message: "name and price are required" });
    }

    const product = new Product({ name, description, price });
    const saved = await product.save();
    res.status(201).json(saved);
  } catch (err) {
    res.status(400).json({ message: err.message });
  }
});

// POST create new user
// We hash the password in the route handler and return the created user without the password field.
app.post("/users", upload.single("profilePic"), async (req, res) => {
  try {
    const { name, email, password } = req.body;
    if (!name || !email || !password) {
      if (req.file) {
        fs.unlinkSync(req.file.path); // delete uploaded file if validation fails
      }
      return res
        .status(400)
        .json({ message: "name, email and password are required" });
    }

    // Hash password
    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);
    const userData = { name, email, password: hashedPassword };
    if (req.file) {
      console.log("Uploaded file:", req.file);
      userData.profilePic = req.file.path;
    }
    const user = new User(userData);

    const newUser = await user.save();

    // Remove password before sending response
    const userResponse = newUser.toObject();
    delete userResponse.password;

    res.status(201).json(userResponse);
  } catch (err) {
    if (req.file) {
      fs.unlinkSync(req.file.path); // delete uploaded file on error
    }
    console.log("Error creating user:", err);
    // Duplicate email will cause a Mongo error because of unique index
    res.status(400).json({ message: err.message });
  }
});

// POST login route
app.post("/login", async (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ message: "Email and password are required" });
  }

  try {
    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ message: "Invalid credentials" });

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch)
      return res.status(401).json({ message: "Invalid credentials" });

    // Sign JWT (make sure JWT_SECRET exists in .env)
    const token = jwt.sign(
      { id: user._id },
      process.env.JWT_SECRET || "default_secret",
      {
        expiresIn: "1h",
      }
    );

    // Return token and user profile (without password)
    const userResponse = user.toObject();
    delete userResponse.password;

    return res.json({
      message: "You are logged in",
      token,
      user: userResponse,
    });
  } catch (err) {
    return res.status(500).json({ message: err.message });
  }
});

// add profile route
app.get("/profile", authenticateToken, async (req, res) => {
  try {
    const user = await User.findById(req.userId).select("-password");
    if (!user) return res.status(404).json({ message: "User not found" });
    res.json(user);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});


// Start Server
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Server is running on port ${PORT}`);
});
