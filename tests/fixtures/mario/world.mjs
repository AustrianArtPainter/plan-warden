export function traverse(seed, bonus) {
  // Replay a fixed input stream, resolving gravity, landings and bonus pickups.
  let y = 0, velocity = 0, coins = 0, jumps = 0;
  for (let x = 0; x < 8192; x++) {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    if (!y && seed % 37 === 0) {
      velocity = 12;
      jumps++;
    }
    if (bonus && y > 16 && x % 17 === 0) coins++;
    y = Math.max(0, y + velocity);
    velocity = y ? velocity - 1 : 0;
  }
  return { jumps, coins };
}
