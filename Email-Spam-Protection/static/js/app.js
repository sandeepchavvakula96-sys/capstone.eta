
document.addEventListener("DOMContentLoaded", function () {

    // Mobile navigation
    const menuToggle = document.getElementById("menuToggle");
    const navLinks = document.getElementById("navLinks");

    if (menuToggle && navLinks) {
        menuToggle.addEventListener("click", function () {
            const isOpen = navLinks.classList.toggle("active");
            menuToggle.setAttribute("aria-expanded", String(isOpen));
        });
    }

    // Close flash messages
    document.querySelectorAll(".flash-close").forEach(button => {
        button.addEventListener("click", function () {
            const message = this.closest(".flash-message");

            if (message) {
                message.style.opacity = "0";
                message.style.transform = "translateY(-10px)";

                setTimeout(() => message.remove(), 250);
            }
        });
    });

    // Reveal animation
    const cards = document.querySelectorAll(
        ".card, .panel, .stat, .feature, .result-card"
    );

    if ("IntersectionObserver" in window) {
        const observer = new IntersectionObserver(entries => {
            entries.forEach(entry => {
                if (entry.isIntersecting) {
                    entry.target.classList.add("visible");
                    observer.unobserve(entry.target);
                }
            });
        }, { threshold: 0.1 });

        cards.forEach(card => observer.observe(card));
    }

});
