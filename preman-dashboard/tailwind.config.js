/** Palet diambil dari logo Premanterminal: merah-oranye di atas biru-baja gelap. */
module.exports = {
  content: ['./assets/index.html'],
  theme: {
    extend: {
      colors: {
        ink: '#0e151c', panel: '#141d26', raise: '#1b2632', line: '#26343f',
        fg: '#d9e0e6', mute: '#8c9aa6', brand: '#f0862a', danger: '#e5484d',
      },
      fontFamily: {
        sans: ['"Plex Sans"', 'system-ui', 'sans-serif'],
        mono: ['"Plex Mono"', 'ui-monospace', 'monospace'],
      },
    },
  },
};
