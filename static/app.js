// FIX (XSS): review text comes from users, so it is inserted as text, never parsed as HTML.
async function load(bookId) {
  const res = await fetch('/reviews/' + encodeURIComponent(bookId));
  const reviews = await res.json();
  const box = document.getElementById('reviews');
  box.replaceChildren(
    ...reviews.map((text) => {
      const p = document.createElement('p');
      p.textContent = text;
      return p;
    })
  );
}
load(1);
