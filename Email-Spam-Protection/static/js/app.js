
document.addEventListener("DOMContentLoaded", function () {

    // ==========================================
    // 1. MOUSE FOLLOW GLOW
    // ==========================================

    if (window.matchMedia("(pointer: fine)").matches) {

        const cursorGlow = document.createElement("div");
        cursorGlow.className = "cursor-glow";

        cursorGlow.style.cssText = `
            position: fixed;
            width: 220px;
            height: 220px;
            border-radius: 50%;
            pointer-events: none;
            z-index: 0;
            transform: translate(-50%, -50%);
            background: radial-gradient(
                circle,
                rgba(139,92,246,.16),
                rgba(56,189,248,.06),
                transparent 70%
            );
            left: -300px;
            top: -300px;
            transition: left .12s ease, top .12s ease;
        `;

        document.body.appendChild(cursorGlow);

        document.addEventListener("mousemove", function (event) {
            cursorGlow.style.left = event.clientX + "px";
            cursorGlow.style.top = event.clientY + "px";
        });
    }


    // ==========================================
    // 2. SCROLL REVEAL ANIMATION
    // ==========================================

    const revealItems = document.querySelectorAll(
        ".panel, .stat, .card, .page-head"
    );

    if ("IntersectionObserver" in window) {

        const observer = new IntersectionObserver(
            function (entries) {

                entries.forEach(function (entry) {

                    if (entry.isIntersecting) {

                        entry.target.classList.add("visible");

                        observer.unobserve(entry.target);
                    }
                });

            },
            { threshold: 0.08 }
        );

        revealItems.forEach(function (item) {

            item.classList.add("reveal");

            observer.observe(item);

        });

    } else {

        revealItems.forEach(item => {
            item.classList.add("visible");
        });

    }


    // ==========================================
    // 3. BUTTON ANIMATION
    // ==========================================

    document.querySelectorAll("button, .btn").forEach(button => {

        button.addEventListener("click", function () {

            if (typeof this.animate === "function") {

                this.animate(
                    [
                        { transform: "scale(1)" },
                        { transform: "scale(.96)" },
                        { transform: "scale(1)" }
                    ],
                    { duration: 180 }
                );

            }

        });

    });


    // ==========================================
    // 4. CARD HOVER EFFECTS
    // ==========================================

    document.querySelectorAll(
        ".panel, .stat, .card"
    ).forEach(card => {

        card.addEventListener("mouseenter", function () {

            this.style.transition =
                "transform .25s ease, box-shadow .25s ease";

        });

    });


    // ==========================================
    // 5. TEXTAREA FOCUS EFFECT
    // ==========================================

    document.querySelectorAll("textarea").forEach(area => {

        area.addEventListener("focus", function () {

            this.style.boxShadow =
                "0 0 0 3px rgba(139,92,246,.18), 0 0 25px rgba(56,189,248,.15)";

        });

        area.addEventListener("blur", function () {

            this.style.boxShadow = "";

        });

    });


    // ==========================================
    // 6. PASSWORD SHOW / HIDE
    // ==========================================

    document.querySelectorAll(
        "[data-toggle-password]"
    ).forEach(toggle => {

        toggle.addEventListener("click", function () {

            const targetId =
                this.getAttribute("data-toggle-password");

            const password =
                document.getElementById(targetId);

            if (!password) return;

            password.type =
                password.type === "password"
                    ? "text"
                    : "password";

            this.textContent =
                password.type === "password"
                    ? "Show"
                    : "Hide";

        });

    });


    // ==========================================
    // 7. CHARACTER COUNTER
    // ==========================================

    document.querySelectorAll(
        "[data-char-counter]"
    ).forEach(counter => {

        const targetId =
            counter.getAttribute("data-char-counter");

        const input =
            document.getElementById(targetId);

        if (!input) return;

        function updateCounter() {

            counter.textContent =
                input.value.length + " characters";

        }

        input.addEventListener("input", updateCounter);

        updateCounter();

    });


    // ==========================================
    // 8. EMAIL SCANNER LOADING EFFECT
    // ==========================================

    document.querySelectorAll(
        'form[action*="detect"], form[data-email-scanner]'
    ).forEach(form => {

        form.addEventListener("submit", function () {

            const submitButton = form.querySelector(
                'button[type="submit"], input[type="submit"]'
            );

            if (!submitButton) return;

            if (form.checkValidity()) {

                submitButton.disabled = true;

                if (submitButton.tagName === "BUTTON") {

                    submitButton.dataset.originalText =
                        submitButton.textContent;

                    submitButton.textContent =
                        "Analyzing Email...";

                } else {

                    submitButton.dataset.originalValue =
                        submitButton.value;

                    submitButton.value =
                        "Analyzing Email...";

                }

            }

        });

    });


    // ==========================================
    // 9. EMAIL INPUT VALIDATION
    // ==========================================

    document.querySelectorAll(
        'input[type="email"]'
    ).forEach(input => {

        input.addEventListener("input", function () {

            this.setCustomValidity("");

        });

        input.addEventListener("invalid", function () {

            this.setCustomValidity(
                "Please enter a valid email address."
            );

        });

    });


    // ==========================================
    // 10. CONFIRM PASSWORD VALIDATION
    // ==========================================

    const password = document.getElementById("password");

    const confirmPassword =
        document.getElementById("confirm_password");

    if (password && confirmPassword) {

        function checkPasswordMatch() {

            if (
                confirmPassword.value &&
                password.value !== confirmPassword.value
            ) {

                confirmPassword.setCustomValidity(
                    "Passwords do not match."
                );

            } else {

                confirmPassword.setCustomValidity("");

            }

        }

        password.addEventListener("input", checkPasswordMatch);

        confirmPassword.addEventListener(
            "input",
            checkPasswordMatch
        );

    }


    // ==========================================
    // 11. SMOOTH SCROLLING
    // ==========================================

    document.querySelectorAll(
        'a[href^="#"]'
    ).forEach(link => {

        link.addEventListener("click", function (event) {

            const href = this.getAttribute("href");

            if (!href || href === "#") return;

            const target = document.querySelector(href);

            if (target) {

                event.preventDefault();

                target.scrollIntoView({
                    behavior: "smooth",
                    block: "start"
                });

            }

        });

    });


    // ==========================================
    // 12. TABLE SEARCH
    // ==========================================

    const tableSearch = document.querySelector(
        "[data-table-search]"
    );

    if (tableSearch) {

        const table = document.querySelector(
            tableSearch.dataset.tableSearch
        );

        if (table) {

            tableSearch.addEventListener("input", function () {

                const searchValue =
                    this.value.toLowerCase().trim();

                table.querySelectorAll("tbody tr").forEach(row => {

                    row.style.display =
                        row.textContent.toLowerCase().includes(searchValue)
                            ? ""
                            : "none";

                });

            });

        }

    }


    // ==========================================
    // 13. COPY EMAIL CONTENT
    // ==========================================

    document.querySelectorAll(
        "[data-copy-target]"
    ).forEach(button => {

        button.addEventListener("click", async function () {

            const targetId =
                this.getAttribute("data-copy-target");

            const target =
                document.getElementById(targetId);

            if (!target) return;

            try {

                await navigator.clipboard.writeText(
                    target.value ?? target.textContent
                );

                const originalText = this.textContent;

                this.textContent = "Copied!";

                setTimeout(() => {

                    this.textContent = originalText;

                }, 1500);

            } catch (error) {

                console.error("Copy failed:", error);

            }

        });

    });


    // ==========================================
    // 14. CURRENT YEAR IN FOOTER
    // ==========================================

    document.querySelectorAll(
        "[data-current-year]"
    ).forEach(element => {

        element.textContent = new Date().getFullYear();

    });


    console.log("MailGuard AI JavaScript loaded successfully!");

});
