// Copyright (c) 2026 Contributors to the Eclipse Foundation
// SPDX-License-Identifier: EPL-2.0

const shapes = {
  package: "M4 9h16v11H4zM2 4h20v5H2zm8 9h4",
  search: "M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0m-2 5 6 6",
  shield: "M12 2 4 5v6q0 7 8 11 8-4 8-11V5z",
  right: "M4 12h16m-6-6 6 6-6 6",
  back: "M20 12H4m6 6-6-6 6-6",
  next: "m9 6 6 6-6 6",
  down: "m6 9 6 6 6-6",
  close: "M6 6l12 12M6 18 18 6",
  plus: "M5 12h14M12 5v14",
  copy: "M10 8h9q2 0 2 2v9q0 2-2 2h-9q-2 0-2-2v-9q0-2 2-2ZM5 16q-2 0-2-2V5q0-2 2-2h9q2 0 2 2",
  sun: "M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1",
  moon: "M20.5 14A9 9 0 0 1 10 3.5 9 9 0 1 0 20.5 14Z",
  box: "m3 7 9-5 9 5v10l-9 5-9-5zM3 7l9 5 9-5m-9 5v10M7.5 4.5l9 5",
  code: "M7 7 2 12l5 5m10-10 5 5-5 5m-3-14-4 18",
  workflow: "M3 3h7v7H3zM14 14h7v7h-7zM6.5 10v4a3.5 3.5 0 0 0 3.5 3.5h4",
  pause: "M7 5v14M17 5v14",
  play: "M6 4l13 8-13 8z",
  step: "M4 5l11 7-11 7zM19 5v14",
  check: "m5 12 4 4 10-10",
  clock: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 7v5l3 2",
  braces: "M9 3H7q-1 0-1 2v4q0 3-3 3 3 0 3 3v4q0 2 1 2h2M15 3h2q1 0 1 2v4q0 3 3 3-3 0-3 3v4q0 2-1 2h-2",
  history: "M3 5v5h5M3.5 10a9 9 0 1 1 .5 6M12 7v5l3 2",
  info: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 11v5m0-9v.1",
}

export function icon(name, size = 17) {
  return `<svg aria-hidden="true" width="${size}" height="${size}" viewBox="0 0 24 24"
    fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round">
    <path d="${shapes[name] || shapes.info}"/></svg>`
}

export function tile() {
  return icon("box", 19)
}

export function escape(value) {
  return String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  })[char])
}
