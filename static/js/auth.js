const themeBtn = document.getElementById("themeBtn");
if (localStorage.getItem("sc-theme") === "dark") document.body.classList.add("dark");
themeBtn.onclick = () => {
  document.body.classList.toggle("dark");
  localStorage.setItem("sc-theme", document.body.classList.contains("dark") ? "dark" : "light");
};

document.querySelectorAll(".tab").forEach(b => {
  b.onclick = () => {
    document.querySelectorAll(".tab").forEach(x => x.classList.remove("active"));
    document.querySelectorAll(".pane").forEach(x => x.classList.remove("active"));
    b.classList.add("active");
    document.getElementById(b.dataset.tab).classList.add("active");
  };
});

function setMsg(el, text, isOk = false) {
  el.textContent = text || "";
  el.classList.toggle("ok", Boolean(isOk));
}

loginBtn.onclick = async () => {
  setMsg(loginMsg, "Validating credentials and sending OTP...");
  loginBtn.disabled = true;
  try {
    const r = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: loginEmail.value, password: loginPassword.value })
    });
    const d = await r.json();
    if (d.ok) {
      setMsg(loginMsg, d.message || "Authentication code sent to your email.", true);
      loginOtpBox.classList.remove("hidden");
    } else {
      setMsg(loginMsg, d.error || "Login failed.");
    }
  } catch (e) {
    setMsg(loginMsg, "Network error while signing in.");
  } finally {
    loginBtn.disabled = false;
  }
};

verifyLoginBtn.onclick = async () => {
  setMsg(loginOtpMsg, "Verifying login code...");
  const r = await fetch("/api/auth/verify-login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: loginEmail.value, code: loginOtpCode.value })
  });
  const d = await r.json();
  if (d.ok) location.href = "/";
  else setMsg(loginOtpMsg, d.error || "Invalid code");
};

resendLoginBtn.onclick = async () => {
  const r = await fetch("/api/auth/resend-code", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: loginEmail.value, purpose: "login" })
  });
  const d = await r.json();
  setMsg(loginOtpMsg, d.ok ? (d.message || "Code resent.") : (d.error || "Resend failed."), Boolean(d.ok));
};

registerBtn.onclick = async () => {
  setMsg(regMsg, "Sending verification email...");
  registerBtn.disabled = true;
  try {
    const r = await fetch("/api/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: regName.value, email: regEmail.value, password: regPassword.value })
    });
    const d = await r.json();
    if (d.ok) {
      setMsg(regMsg, d.message || "Verification email sent", true);
      verifyBox.classList.remove("hidden");
    } else {
      setMsg(regMsg, d.error || "Registration failed.");
    }
  } catch (e) {
    setMsg(regMsg, "Network error while registering.");
  } finally {
    registerBtn.disabled = false;
  }
};

verifyBtn.onclick = async () => {
  setMsg(verifyMsg, "Verifying code...");
  const r = await fetch("/api/auth/verify-email", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: regEmail.value, code: verifyCode.value })
  });
  const d = await r.json();
  if (d.ok) location.href = "/";
  else setMsg(verifyMsg, d.error || "Invalid code");
};

resendRegBtn.onclick = async () => {
  const r = await fetch("/api/auth/resend-code", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: regEmail.value, purpose: "verification" })
  });
  const d = await r.json();
  setMsg(verifyMsg, d.ok ? (d.message || "Verification email sent") : (d.error || "Resend failed."), Boolean(d.ok));
};
