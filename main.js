/**
 * main.js — Client-side validation, UX enhancements, and
 *           micro-interactions for the Secure Login System.
 */

/* ── Flash message management ──────────────────────────────── */
function initFlashes() {
  const flashes = document.querySelectorAll('.flash');
  flashes.forEach(flash => {
    const closeBtn = flash.querySelector('.flash-close');
    if (closeBtn) {
      closeBtn.addEventListener('click', () => dismissFlash(flash));
    }
    // Auto-dismiss after 4s
    setTimeout(() => dismissFlash(flash), 4000);
  });
}

function dismissFlash(el) {
  if (!el || el.classList.contains('out')) return;
  el.classList.add('out');
  el.addEventListener('animationend', () => el.remove(), { once: true });
}

/* ── Password strength meter ────────────────────────────────── */
function initPasswordStrength() {
  const passwordInput = document.getElementById('password');
  const meter = document.getElementById('strengthMeter');
  if (!passwordInput || !meter) return;

  const bars  = meter.querySelectorAll('.strength-bar');
  const label = meter.querySelector('.strength-label');

  passwordInput.addEventListener('input', () => {
    const val   = passwordInput.value;
    const score = calculateStrength(val);
    meter.classList.toggle('visible', val.length > 0);

    const levels = ['', 'weak', 'fair', 'good', 'strong'];
    const colors = { weak: '#ef4444', fair: '#f59e0b', good: '#3b82f6', strong: '#10b981' };
    const labels = { weak: 'Weak', fair: 'Fair', good: 'Good', strong: 'Strong' };

    bars.forEach((bar, i) => {
      bar.className = 'strength-bar';
      if (i < score) bar.classList.add(`active-${levels[score]}`);
    });

    if (score > 0) {
      label.textContent = labels[levels[score]];
      label.style.color = colors[levels[score]];
    }
  });
}

function calculateStrength(password) {
  if (!password) return 0;
  let score = 0;
  if (password.length >= 8)  score++;
  if (password.length >= 12) score++;
  if (/[A-Z]/.test(password) && /[a-z]/.test(password)) score++;
  if (/\d/.test(password))   score++;
  if (/[!@#$%^&*(),.?":{}|<>_\-]/.test(password)) score++;
  return Math.min(4, Math.max(1, Math.ceil(score * 4 / 5)));
}

/* ── Toggle password visibility ─────────────────────────────── */
function initPasswordToggle() {
  document.querySelectorAll('.toggle-password').forEach(btn => {
    btn.addEventListener('click', () => {
      const targetId = btn.getAttribute('data-target');
      const input    = document.getElementById(targetId);
      if (!input) return;
      const isPassword = input.type === 'password';
      input.type = isPassword ? 'text' : 'password';
      btn.textContent = isPassword ? '🙈' : '👁️';
    });
  });
}

/* ── Real-time form validation ──────────────────────────────── */
function initFormValidation() {
  const form = document.getElementById('registerForm');
  if (!form) return;

  const usernameInput = document.getElementById('username');
  const emailInput    = document.getElementById('email');
  const passInput     = document.getElementById('password');
  const confirmInput  = document.getElementById('confirm_password');

  function setFieldState(input, isValid, msg) {
    const wrapper = input.closest('.form-group');
    if (!wrapper) return;
    let hint = wrapper.querySelector('.field-hint');
    if (!hint) {
      hint = document.createElement('p');
      hint.className = 'field-hint';
      hint.style.cssText = 'font-size:0.75rem;margin-top:4px;transition:all 0.2s';
      wrapper.appendChild(hint);
    }
    if (input.value.length === 0) {
      hint.textContent = '';
      input.style.borderColor = '';
      return;
    }
    hint.textContent = msg;
    hint.style.color = isValid ? '#10b981' : '#ef4444';
    input.style.borderColor = isValid
      ? 'rgba(16,185,129,0.5)'
      : 'rgba(239,68,68,0.5)';
  }

  if (usernameInput) {
    usernameInput.addEventListener('input', () => {
      const v = usernameInput.value.trim();
      const ok = /^[a-zA-Z0-9_]{3,32}$/.test(v);
      setFieldState(usernameInput, ok,
        ok ? '✓ Username looks good' : 'Use 3–32 characters: letters, digits, underscores');
    });
  }

  if (emailInput) {
    emailInput.addEventListener('input', () => {
      const v = emailInput.value.trim();
      const ok = /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v);
      setFieldState(emailInput, ok,
        ok ? '✓ Valid email address' : 'Enter a valid email address');
    });
  }

  if (confirmInput && passInput) {
    confirmInput.addEventListener('input', () => {
      const match = confirmInput.value === passInput.value;
      setFieldState(confirmInput, match,
        match ? '✓ Passwords match' : 'Passwords do not match');
    });
  }
}

/* ── OTP auto-format ────────────────────────────────────────── */
function initOtpInput() {
  const otp = document.getElementById('otpInput');
  if (!otp) return;
  otp.addEventListener('input', () => {
    otp.value = otp.value.replace(/\D/g, '').slice(0, 6);
  });
  otp.addEventListener('paste', (e) => {
    e.preventDefault();
    const pasted = (e.clipboardData || window.clipboardData).getData('text');
    otp.value = pasted.replace(/\D/g, '').slice(0, 6);
  });
}

/* ── Copy secret key to clipboard ───────────────────────────── */
function initCopySecret() {
  const secretEl = document.getElementById('secretCode');
  if (!secretEl) return;
  secretEl.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(secretEl.textContent.trim());
      const original = secretEl.textContent;
      secretEl.textContent = '✓ Copied!';
      setTimeout(() => { secretEl.textContent = original; }, 1500);
    } catch {
      secretEl.select?.();
    }
  });
}

/* ── Submit button loading state ────────────────────────────── */
function initSubmitLoading() {
  document.querySelectorAll('form').forEach(form => {
    form.addEventListener('submit', () => {
      const btn = form.querySelector('button[type="submit"]');
      if (btn) btn.classList.add('loading');
    });
  });
}

/* ── Smooth scroll + keyboard nav ───────────────────────────── */
function initKeyboardNav() {
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      const flashes = document.querySelectorAll('.flash');
      flashes.forEach(dismissFlash);
    }
  });
}

/* ── Init all ───────────────────────────────────────────────── */
document.addEventListener('DOMContentLoaded', () => {
  initFlashes();
  initPasswordStrength();
  initPasswordToggle();
  initFormValidation();
  initOtpInput();
  initCopySecret();
  initSubmitLoading();
  initKeyboardNav();
});
