require("dotenv").config();

const express = require("express");
const session = require("express-session");
const pgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;

if (!process.env.DATABASE_URL || !process.env.SESSION_SECRET) {
  throw new Error("DATABASE_URL and SESSION_SECRET are required.");
}

if (process.env.NODE_ENV === "production" &&
    (!process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD)) {
  throw new Error("Set ADMIN_EMAIL and ADMIN_PASSWORD in production.");
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DB_SSL === "true"
    ? { rejectUnauthorized: true }
    : undefined
});

app.set("trust proxy", 1);
app.use(helmet());
app.use(express.json({ limit: "20kb" }));
app.use(express.urlencoded({ extended: false }));

app.use(session({
  store: new pgSession({
    pool,
    createTableIfMissing: true
  }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 1000 * 60 * 60 * 8
  }
}));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-7",
  legacyHeaders: false
});

function requireOwner(req, res, next) {
  if (!req.session.ownerId) {
    return res.status(401).json({ error: "Please log in." });
  }
  next();
}

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS admins (
      id SERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS projects (
      id SERIAL PRIMARY KEY,
      title TEXT NOT NULL,
      description TEXT NOT NULL,
      tech_stack TEXT NOT NULL DEFAULT '',
      project_url TEXT NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS messages (
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT NOT NULL,
      message TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);

  if (process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD) {
    const email = process.env.ADMIN_EMAIL.toLowerCase().trim();
    const hash = await bcrypt.hash(process.env.ADMIN_PASSWORD, 12);

    await pool.query(
      `INSERT INTO admins (email, password_hash)
       VALUES ($1, $2)
       ON CONFLICT (email) DO NOTHING`,
      [email, hash]
    );
  }
}

// Public portfolio API
app.get("/api/projects", async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT id, title, description, tech_stack, project_url FROM projects ORDER BY created_at DESC"
    );
    res.json(result.rows);
  } catch (error) {
    res.status(500).json({ error: "Could not load projects." });
  }
});

// Contact form API
app.post("/api/contact", async (req, res) => {
  const { name, email, message } = req.body;

  if (
    typeof name !== "string" ||
    typeof email !== "string" ||
    typeof message !== "string" ||
    !name.trim() ||
    !email.trim() ||
    !message.trim() ||
    name.length > 100 ||
    email.length > 254 ||
    message.length > 3000
  ) {
    return res.status(400).json({ error: "Please enter valid contact details." });
  }

  try {
    await pool.query(
      "INSERT INTO messages (name, email, message) VALUES ($1, $2, $3)",
      [name.trim(), email.trim(), message.trim()]
    );
    res.status(201).json({ message: "Message received. Thank you!" });
  } catch (error) {
    res.status(500).json({ error: "Could not save your message." });
  }
});

// Owner login
app.post("/api/login", loginLimiter, async (req, res) => {
  const { email, password } = req.body;

  if (typeof email !== "string" || typeof password !== "string") {
    return res.status(400).json({ error: "Email and password are required." });
  }

  try {
    const result = await pool.query(
      "SELECT id, email, password_hash FROM admins WHERE email = $1",
      [email.toLowerCase().trim()]
    );

    const admin = result.rows[0];
    const valid = admin && await bcrypt.compare(password, admin.password_hash);

    if (!valid) {
      return res.status(401).json({ error: "Invalid login details." });
    }

    req.session.regenerate((err) => {
      if (err) return res.status(500).json({ error: "Login failed." });

      req.session.ownerId = admin.id;
      res.json({ message: "Login successful." });
    });
  } catch (error) {
    res.status(500).json({ error: "Login service unavailable." });
  }
});

app.post("/api/logout", requireOwner, (req, res) => {
  req.session.destroy(() => {
    res.clearCookie("connect.sid");
    res.json({ message: "Logged out." });
  });
});

app.get("/api/me", (req, res) => {
  res.json({ authenticated: Boolean(req.session.ownerId) });
});

// Owner-only project management
app.post("/api/projects", requireOwner, async (req, res) => {
  const { title, description, tech_stack = "", project_url = "" } = req.body;

  if (
    typeof title !== "string" ||
    typeof description !== "string" ||
    typeof tech_stack !== "string" ||
    typeof project_url !== "string" ||
    !title.trim() ||
    !description.trim() ||
    title.length > 120 ||
    description.length > 2000 ||
    tech_stack.length > 300 ||
    project_url.length > 500
  ) {
    return res.status(400).json({ error: "Invalid project details." });
  }

  try {
    const result = await pool.query(
      `INSERT INTO projects (title, description, tech_stack, project_url)
       VALUES ($1, $2, $3, $4) RETURNING *`,
      [title.trim(), description.trim(), tech_stack.trim(), project_url.trim()]
    );
    res.status(201).json(result.rows[0]);
  } catch (error) {
    res.status(500).json({ error: "Could not create project." });
  }
});

app.delete("/api/projects/:id", requireOwner, async (req, res) => {
  const id = Number(req.params.id);

  if (!Number.isInteger(id) || id < 1) {
    return res.status(400).json({ error: "Invalid project ID." });
  }

  try {
    await pool.query("DELETE FROM projects WHERE id = $1", [id]);
    res.json({ message: "Project deleted." });
  } catch (error) {
    res.status(500).json({ error: "Could not delete project." });
  }
});

app.get("/api/messages", requireOwner, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT id, name, email, message, created_at FROM messages ORDER BY created_at DESC"
    );
    res.json(result.rows);
  } catch (error) {
    res.status(500).json({ error: "Could not load messages." });
  }
});

app.use(express.static(path.join(__dirname, "public")));

app.get("/admin", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "admin.html"));
});

app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

initializeDatabase()
  .then(() => {
    app.listen(PORT, "0.0.0.0", () => {
      console.log(`Portfolio running on port ${PORT}`);
    });
  })
  .catch((error) => {
    console.error("Startup failed:", error);
    process.exit(1);
  });