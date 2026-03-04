<?php
session_start();
include "db.php";

// Handle Signup
if (isset($_POST['signup'])) {
    $username = $_POST['signup-username'];
    $email = $_POST['signup-email'];
    $password = password_hash($_POST['signup-password'], PASSWORD_BCRYPT);

    $checkUser = $conn->prepare("SELECT * FROM users WHERE email=? OR username=?");
    $checkUser->bind_param("ss", $email, $username);
    $checkUser->execute();
    $result = $checkUser->get_result();

    if ($result->num_rows > 0) {
        $_SESSION['message'] = ["User already exists!", "crimson"];
    } else {
        $stmt = $conn->prepare("INSERT INTO users (username, email, password) VALUES (?, ?, ?)");
        $stmt->bind_param("sss", $username, $email, $password);
        $stmt->execute();
        $_SESSION['message'] = ["Signup successful! You can log in.", "green"];
    }
    header("Location: index.php");
    exit();
}

// Handle Login
if (isset($_POST['login'])) {
    $username = $_POST['login-username'];
    $password = $_POST['login-password'];

    $stmt = $conn->prepare("SELECT * FROM users WHERE username=? OR email=?");
    $stmt->bind_param("ss", $username, $username);
    $stmt->execute();
    $result = $stmt->get_result();

    if ($row = $result->fetch_assoc()) {
        if (password_verify($password, $row['password'])) {
            $_SESSION['user'] = $row['username'];
            $_SESSION['message'] = ["Login successful!", "green"];
        } else {
            $_SESSION['message'] = ["Invalid password.", "crimson"];
        }
    } else {
        $_SESSION['message'] = ["User not found.", "crimson"];
    }
    header("Location: index.php");
    exit();
}

// Handle Forgot Password (dummy - just show message)
if (isset($_POST['forgot'])) {
    $email = $_POST['forgot-email'];
    if ($email == "") {
        $_SESSION['message'] = ["Please enter your email.", "crimson"];
    } else {
        $_SESSION['message'] = ["Password reset link sent to your email (demo).", "orange"];
    }
    header("Location: index.php");
    exit();
}

// Handle Logout
if (isset($_GET['logout'])) {
    session_destroy();
    header("Location: index.php");
    exit();
}
?>
<!DOCTYPE html>
<html>
<head>
<link rel="stylesheet"href="css.css">
<meta charset="UTF-8">
<title>Auth System (PHP + MySQL)</title>
<style>

</style>
</head>
<body>
<header>
    <div class="logo">
      <img src="logo.png" alt="Sterling Logo">
      </div>
    <nav>
      <a href="indtex.html">Home</a>
      <a href="info.html">Information</a>
      <a href="photos.html">Photos</a>
      <a href="vedio.html">Video</a>
      <a href="about us.html">About Us</a>
      <a href="reviwes.html">Reviews</a>
      <a href="#">Login/Signup</a>
      <a href="booking.html">Booking</a>
    </nav>
  </header>
<div class="container">

  <!-- Login Form -->
  <form method="POST" id="login-form" class="form <?php echo !isset($_SESSION['user']) ? 'active' : ''; ?>">
    <h2>Login</h2>
    <input type="text" name="login-username" placeholder="Username or Email" required>
    <input type="password" name="login-password" placeholder="Password" required>
    <button type="submit" name="login">Login</button>
    <span class="toggle-link" onclick="showForm('signup')">Don't have an account? Sign up</span>
    <span class="toggle-link" onclick="showForm('forgot')">Forgot Password?</span>
  </form>

  <!-- Signup Form -->
  <form method="POST" id="signup-form" class="form">
    <h2>Signup</h2>
    <input type="text" name="signup-username" placeholder="Username" required>
    <input type="email" name="signup-email" placeholder="Email" required>
    <input type="password" name="signup-password" placeholder="Password" required>
    <button type="submit" name="signup">Sign Up</button>
    <span class="toggle-link" onclick="showForm('login')">Already have an account? Login</span>
  </form>

  <!-- Forgot Password Form -->
  <form method="POST" id="forgot-form" class="form">
    <h2>Forgot Password</h2>
    <input type="email" name="forgot-email" placeholder="Enter your email">
    <button type="submit" name="forgot">Send Reset Link</button>
    <span class="toggle-link" onclick="showForm('login')">Back to Login</span>
  </form>

  <!-- Logout -->
  <div id="logout-section" class="logout-section <?php echo isset($_SESSION['user']) ? 'active' : ''; ?>">
    <h2>Welcome, <?php echo isset($_SESSION['user']) ? $_SESSION['user'] : 'User'; ?>!</h2>
    <a href="index.php?logout=true"><button type="button">Logout</button></a>
  </div>
</div>

<!-- Message Box -->
<?php if (isset($_SESSION['message'])): ?>
  <div class="message-box" style="background:<?php echo $_SESSION['message'][1]; ?>">
    <?php echo $_SESSION['message'][0]; ?>
  </div>
  <?php unset($_SESSION['message']); ?>
<?php endif; ?>

<script>
function showForm(formId) {
  document.querySelectorAll('.form').forEach(f => f.classList.remove('active'));
  document.getElementById(formId+'-form').classList.add('active');
}
</script>
</body>
</html>
