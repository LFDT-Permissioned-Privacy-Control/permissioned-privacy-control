export function saveJSON(name: string, value: unknown, check: () => void) {
  check()
  const url = URL.createObjectURL(
    new Blob([JSON.stringify(value, null, 2) + '\n'], { type: 'application/json' }),
  )
  try {
    const link = document.createElement('a')
    link.href = url
    link.download = name
    check()
    link.click()
  } finally {
    URL.revokeObjectURL(url)
  }
}
