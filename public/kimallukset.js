// Scatters sparkles over the snowy lower part of the background photo.
(() => {
    const layer = document.querySelector('.kimallukset')
    if (!layer || matchMedia('(prefers-reduced-motion: reduce)').matches) return
    const count = Math.round(Math.min(32, Math.max(14, innerWidth / 50)))
    for (let i = 0; i < count; i++) {
        const s = document.createElement('span')
        s.className = 'kimallus'
        s.style.left = `${(Math.random() * 96 + 2).toFixed(1)}%`
        s.style.top = `${(Math.random() * 38 + 58).toFixed(1)}%`
        s.style.scale = (Math.random() * 0.7 + 0.5).toFixed(2)
        s.style.animationDuration = `${(Math.random() * 3 + 4).toFixed(1)}s`
        s.style.animationDelay = `${(-Math.random() * 7).toFixed(1)}s`
        layer.appendChild(s)
    }
})()
