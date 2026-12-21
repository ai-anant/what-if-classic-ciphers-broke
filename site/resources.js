/* Filter, sort and count the tools table. Runs on the DOM that build.py emitted. */
(function () {
  "use strict";
  const table = document.getElementById("res-body");
  if (!table) return;
  const rows = Array.from(table.rows);
  const q = document.getElementById("res-q");
  const cat = document.getElementById("res-cat");
  const sort = document.getElementById("res-sort");
  const count = document.getElementById("res-count");

  function apply() {
    const needle = (q.value || "").toLowerCase().trim();
    const c = cat.value;
    let shown = 0;
    rows.forEach((r) => {
      const text = (r.dataset.search || "").toLowerCase();
      const ok = (!needle || text.includes(needle)) && (!c || r.dataset.cat === c);
      r.style.display = ok ? "" : "none";
      if (ok) shown++;
    });
    const by = sort.value;
    const sorted = rows.slice().sort((a, b) => {
      if (by === "stars") return (Number(b.dataset.stars) || 0) - (Number(a.dataset.stars) || 0);
      if (by === "updated") return (b.dataset.updated || "").localeCompare(a.dataset.updated || "");
      return (a.dataset.name || "").localeCompare(b.dataset.name || "");
    });
    sorted.forEach((r) => table.appendChild(r));
    count.textContent = shown + " of " + rows.length + " shown";
  }
  [q, cat, sort].forEach((el) => el.addEventListener("input", apply));
  apply();
})();
