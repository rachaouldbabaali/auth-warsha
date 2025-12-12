import express from "express";
import mongoose from "mongoose";
import "dotenv/config"; // loads variables from .env into process.env
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken"; // JSON Web Token library
import User from "./models/User.js";
import Product from "./models/Product.js";

const app = express();

// Middleware: parse JSON bodies
app.use(express.json());

// MongoDB connection URI (from .env or default local DB)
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
// GET /products - any authenticated user can view products
app.get("/products", authenticateToken, async (req, res) => {
  try {
    const products = await Product.find();
    res.json(products);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// POST /products - only admins can add products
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
app.post("/users", async (req, res) => {
  try {
    const { name, email, password } = req.body;
    if (!name || !email || !password) {
      return res
        .status(400)
        .json({ message: "name, email and password are required" });
    }

    // Hash password
    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);

    const user = new User({
      name,
      email,
      password: hashedPassword,
    });

    const newUser = await user.save();

    // Remove password before sending response
    const userResponse = newUser.toObject();
    delete userResponse.password;

    res.status(201).json(userResponse);
  } catch (err) {
    // Duplicate email will cause a Mongo error because of unique index
    res.status(400).json({ message: err.message });
  }
});

// POST login route
// Accepts { email, password } in the request body.
// On success returns a signed JWT which the client should use for
// authenticated requests (Authorization: Bearer <token>).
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

// Start Server
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Server is running on port ${PORT}`);
});
