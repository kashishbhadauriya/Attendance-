const express = require("express");
const bcrypt = require("bcryptjs");
const session = require("express-session");
const bodyParser = require("body-parser");
const path = require("path");
const { createTokenForUser, checkForAuthentication } = require("./authMiddleware");

const app = express();
const PORT = 3000;

// Middleware
app.set("view engine", "ejs");
app.use(express.static("public"));
app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());

// Session setup (must be BEFORE checkForAuthentication)
app.use(session({
  secret: "secretKey",
  resave: false,
  saveUninitialized: true
}));

app.use(checkForAuthentication);

// Fake user database
const users = [];

// Routes
app.get("/", (req, res) => {
  res.render("login", { error: null });
});

app.get("/signup", (req, res) => {
  res.render("signup", { error: null });
});

app.post("/signup", (req, res) => {
  const { username, password } = req.body;

  const existingUser = users.find(u => u.username === username);
  if (existingUser) {
    return res.render("signup", { error: "User already exists!" });
  }

  const hashedPassword = bcrypt.hashSync(password, 10);
  users.push({ username, password: hashedPassword });

  // Set session after signup
  req.session.user = { username }; // Only username for session
  res.redirect("/dashboard");
});

app.post("/login", (req, res) => {
  const { username, password } = req.body;
  const user = users.find(u => u.username === username);

  if (!user) {
    return res.render("login", { error: "User not found!" });
  }

  if (!bcrypt.compareSync(password, user.password)) {
    return res.render("login", { error: "Invalid password!" });
  }

  // ✅ Corrected session assignment
  req.session.user = { username: user.username };
  res.redirect("/dashboard");
});

// Dashboard
app.get("/dashboard", (req, res) => {
  if (!req.session.user) {
    return res.redirect("/");
  }
  res.render("dashboard", { user: req.session.user });
});







// Logout
app.get("/logout", (req, res) => {
  req.session.destroy();
  res.redirect("/");
});

app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));
