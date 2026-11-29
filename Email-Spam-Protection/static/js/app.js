document.addEventListener("DOMContentLoaded", () => {
  const area = document.getElementById("emailContent");
  const count = document.getElementById("charCount");
  if (area && count) {
    const update = () => count.textContent = area.value.length;
    area.addEventListener("input", update); update();
  }
});
