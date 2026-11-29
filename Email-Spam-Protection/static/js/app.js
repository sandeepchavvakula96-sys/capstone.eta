document.addEventListener("DOMContentLoaded", function () {

    // Button click effect
    document.querySelectorAll("button, .btn").forEach(function (button) {
        button.addEventListener("click", function () {
            button.style.transform = "scale(0.96)";

            setTimeout(function () {
                button.style.transform = "";
            }, 150);
        });
    });

    // Automatically remove flash messages
    document.querySelectorAll(".flash-message").forEach(function (message) {
        setTimeout(function () {
            message.style.opacity = "0";
            message.style.transition = "opacity 0.5s";

            setTimeout(function () {
                message.remove();
            }, 500);
        }, 5000);
    });

});