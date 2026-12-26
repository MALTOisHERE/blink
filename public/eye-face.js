// ── The face around the hero eye ─────────────────────────────────────────────
// Where to put the characters that draw a face, in the eye's own units: the
// hero eye is its left one, at 0,0, and is about 3.2 wide. Characters gather
// where the surface turns away or a feature sits, so the face reads as a
// drawing on a light page and on a dark one alike.
export const OTHER_EYE = 6.5;
const MIDDLE = OTHER_EYE / 2;
const TOP = 10.2, CHIN = -12, HALF_WIDTH = 7.6;

const bump = (d, width) => Math.exp(-((d / width) ** 2));

// Half the face's width at a height: a dome above the eyes, a jaw below.
function halfWidth(y) {
  const t = Math.min(1, y > 0 ? y / TOP : y / CHIN);
  return y > 0
    ? HALF_WIDTH * (1 - t ** 2.4) ** 0.46
    : HALF_WIDTH * (1 - 0.42 * t ** 2) * (1 - t ** 6) ** 0.42;
}

// How far the skin stands out; x is measured from the middle of the face.
function height(x, y) {
  const across = Math.min(1, Math.abs(x) / (halfWidth(y) || 1));
  const along = Math.min(1, y > 0 ? y / TOP : y / CHIN);
  let z = 6.4 * Math.sqrt(1 - across ** 2) * Math.sqrt(1 - 0.98 * along ** 5) - 5.3;
  const down = Math.max(0, Math.min(1, (1.2 - y) / 5.4)); // along the nose, from the brow to its tip
  z += 2.7 * down ** 0.8 * bump(x, 0.75 + 0.55 * down) * (y > -4.2 ? 1 : bump(y + 4.2, 0.6));
  z += 0.7 * bump(Math.abs(x) - 1.35, 0.6) * bump(y + 4.1, 0.7);  // nostrils
  z += 0.9 * bump(y - 2.5, 0.9) * bump(Math.abs(x) - 3.1, 2.6);   // brows
  z -= 1.1 * bump(Math.abs(x) - MIDDLE, 1.9) * bump(y, 1.3);      // eye sockets
  z += 0.75 * bump(x, 2.4) * (bump(y + 6.5, 0.45) + bump(y + 7.6, 0.55)); // lips
  z += 0.7 * bump(x, 1.7) * bump(y + 10, 0.9);                    // chin
  return z;
}

// The parts a sketch would draw as lines, from 0 to 1.
function feature(x, y) {
  const side = Math.abs(x);
  const brow = bump(y - 2.35 - 0.5 * Math.sin((side - 1.3) / 3.9 * 2.6), 0.3) * (side > 1.3 && side < 5.4 ? 1 : 0);
  const mouth = bump(y + 7.05 + 0.12 * Math.cos(x * 2.2), 0.16) * (side < 2.5 ? 1 : 0);
  const lips = 0.45 * bump(y + 7.05, 0.75) * bump(x, 1.9);
  const nostril = bump(side - 0.8, 0.42) * bump(y + 4.75, 0.24);
  return Math.min(1, brow + mouth + lips + nostril);
}

// One character: x, y, z and how strongly it shows. Null where none belongs.
function place() {
  const y = CHIN + Math.random() * (TOP - CHIN);
  const x = (Math.random() * 2 - 1) * halfWidth(y);
  const onEye = (Math.abs(Math.abs(x) - MIDDLE) / 2) ** 2 + (y / 1.1) ** 2 < 1;
  if (onEye) return null; // the real eyes go here
  const step = 0.12;
  const slopeX = (height(x + step, y) - height(x - step, y)) / (2 * step);
  const slopeY = (height(x, y + step) - height(x, y - step)) / (2 * step);
  const facing = 1 / Math.hypot(slopeX, slopeY, 1);
  const line = feature(x, y);
  const toEnd = Math.min(TOP - y, y - CHIN); // the crown and chin, which are too flat to gather enough
  const edge = 0.7 * Math.max(0, 1 - toEnd / 0.35);
  const strength = Math.min(1, 0.07 + 0.8 * (1 - facing) ** 1.4 + line + edge);
  return Math.random() < strength ? [x + MIDDLE, y, height(x, y), 0.35 + 0.65 * Math.max(line, strength)] : null;
}

export function buildFace(count) {
  const points = [];
  while (points.length < count) {
    const point = place();
    if (point) points.push(point);
  }
  return points;
}
