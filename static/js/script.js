// Auto-advance between OTP digit boxes, support paste-the-whole-code,
// and backspace-to-previous-box.
function initOtpBoxes() {
  const boxes = document.querySelectorAll(".otp-box");
  if (!boxes.length) return;

  boxes.forEach((box, i) => {
    box.addEventListener("input", () => {
      box.value = box.value.replace(/[^0-9]/g, "").slice(0, 1);
      if (box.value && boxes[i + 1]) {
        boxes[i + 1].focus();
      }
    });

    box.addEventListener("keydown", (e) => {
      if (e.key === "Backspace" && !box.value && boxes[i - 1]) {
        boxes[i - 1].focus();
      }
    });

    box.addEventListener("paste", (e) => {
      e.preventDefault();
      const digits = (e.clipboardData.getData("text") || "").replace(/[^0-9]/g, "");
      if (!digits) return;
      boxes.forEach((b, idx) => {
        b.value = digits[idx] || "";
      });
      const next = boxes[Math.min(digits.length, boxes.length) - 1];
      if (next) next.focus();
    });
  });
}

// Visual-only countdown of the OTP expiry window. The server is the
// source of truth for actual expiry - this just sets user expectations
// and nudges them toward the resend button once time is up.
function startCountdown(totalSeconds) {
  const timerEl = document.getElementById("timer");
  const wrapEl = document.getElementById("countdown");
  const resendBtn = document.getElementById("resend-btn");
  if (!timerEl) return;

  let remaining = totalSeconds;

  const tick = () => {
    const m = Math.floor(remaining / 60).toString().padStart(2, "0");
    const s = (remaining % 60).toString().padStart(2, "0");
    timerEl.textContent = `${m}:${s}`;

    if (remaining <= 0) {
      wrapEl.classList.add("expired");
      timerEl.parentElement.firstChild.textContent = "Code expired \u2014 ";
      clearInterval(interval);
      return;
    }
    remaining -= 1;
  };

  tick();
  const interval = setInterval(tick, 1000);
}

// Simple resend cooldown UX: disable the button for a short window right
// after it's clicked so people don't hammer it while the request is in flight.
document.addEventListener("DOMContentLoaded", () => {
  const resendForm = document.getElementById("resend-form");
  if (!resendForm) return;
  resendForm.addEventListener("submit", () => {
    const btn = document.getElementById("resend-btn");
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Sending...";
    }
  });
});
