// Shows HTML sent by the server, keeping only what the templates use. The server escapes
// what it logs, which attackers choose: this holds even if it missed something.
const TAGS = new Set([
  "a", "button", "details", "div", "figcaption", "figure", "h2", "h3", "nav", "p",
  "section", "span", "strong", "summary", "time",
  "table", "tbody", "td", "th", "thead", "tr",
  "line", "path", "rect", "svg", "title",
]);
const ATTRIBUTES = new Set([
  "aria-describedby", "aria-haspopup", "aria-hidden", "aria-label", "aria-labelledby",
  "class", "data-active", "data-disabled", "data-job", "data-state", "datetime", "id",
  "inert", "popovertarget", "role", "scope", "type",
  "d", "height", "preserveAspectRatio", "stroke", "viewBox", "width",
  "x", "x1", "x2", "y", "y1", "y2",
]);

function isAllowed({ name, value }) {
  if (name === "href") {
    return URL.canParse(value, location.href) &&
      new URL(value, location.href).origin === location.origin;
  }
  if (name === "style") return /^bottom: [\d.]+%$/.test(value);
  return ATTRIBUTES.has(name);
}

function copy(node) {
  if (node.nodeType === Node.TEXT_NODE) return [document.createTextNode(node.data)];
  if (node.nodeType !== Node.ELEMENT_NODE || !TAGS.has(node.localName)) return [];
  const element = document.createElementNS(node.namespaceURI, node.localName);
  for (const attribute of node.attributes) {
    if (isAllowed(attribute)) element.setAttribute(attribute.name, attribute.value);
  }
  element.append(...copyAll(node));
  return [element];
}

function copyAll(parent) {
  return [...parent.childNodes].flatMap(copy);
}

export function showHtml(target, html) {
  // A parsed document is inert: it runs no script and loads nothing.
  const parsed = new DOMParser().parseFromString(html, "text/html");
  target.replaceChildren(...copyAll(parsed.body));
}
