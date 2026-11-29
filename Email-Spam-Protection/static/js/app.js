
document.addEventListener("DOMContentLoaded", () => {

    // 1. Mobile navigation
    const navToggle = document.querySelector(".nav-toggle");
    const navLinks = document.querySelector(".navlinks");

    if (navToggle && navLinks) {
        navToggle.addEventListener("click", () => {
            navLinks.classList.toggle("nav-open");
        });
    }

    // 2. Email character counter
    const emailInput = document.querySelector("#email_text");
    const charCount = document.querySelector("#char-count");

    if (emailInput && charCount) {
        const updateCount = () => {
            charCount.textContent =
                `${emailInput.value.length} / 15000 characters`;
        };

        emailInput.addEventListener("input", updateCount);
        updateCount();
    }

    // 3. Confirm before logout
    document.querySelectorAll(".logout-link").forEach(link => {
        link.addEventListener("click", event => {
            const confirmed = confirm("Are you sure you want to log out?");
            if (!confirmed) {
                event.preventDefault();
            }
        });
    });

    // 4. Password visibility
    document.querySelectorAll("[data-toggle-password]").forEach(button => {
        button.addEventListener("click", () => {
            const input = document.querySelector(
                button.dataset.togglePassword
            );

            if (!input) return;

            input.type = input.type === "password" ? "text" : "password";
            button.textContent =
                input.type === "password" ? "Show" : "Hide";
        });
    });

    // 5. Auto-hide flash messages
    document.querySelectorAll(".flash").forEach(message => {
        window.setTimeout(() => {
            message.classList.add("flash-hide");

            window.setTimeout(() => {
                message.remove();
            }, 400);
        }, 5000);
    });

    // 6. Reveal animation
    const revealElements = document.querySelectorAll(
        ".feature, .stat, .panel, .hero-card"
    );

    if ("IntersectionObserver" in window) {
        const observer = new IntersectionObserver(entries => {
            entries.forEach(entry => {
                if (entry.isIntersecting) {
                    entry.target.classList.add("visible");
                    observer.unobserve(entry.target);
                }
            });
        }, { threshold: 0.12 });

        revealElements.forEach(element => {
            element.classList.add("reveal");
            observer.observe(element);
        });
    } else {
        revealElements.forEach(element => {
            element.classList.add("visible");
        });
    }

    // 7. Button loading effect
    document.querySelectorAll("form").forEach(form => {
        form.addEventListener("submit", () => {
            const submitButton = form.querySelector(
                'button[type="submit"], input[type="submit"]'
            );

            if (submitButton && form.checkValidity()) {
                submitButton.disabled = true;

                if (submitButton.tagName === "BUTTON") {
                    submitButton.textContent = "Please wait...";
                }
            }
        });
    });

});
