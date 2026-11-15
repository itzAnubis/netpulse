export function ipToInt(ip) {
  const parts = String(ip || '').trim().split('.')
  if (parts.length !== 4) return null
  let num = 0
  for (const p of parts) {
    const n = Number(p)
    if (!Number.isInteger(n) || n < 0 || n > 255) return null
    num = (num << 8) | n
  }
  return num >>> 0
}

export function ipInCidr(ip, cidr) {
  if (!cidr) return true
  const [netStr, prefixStr] = String(cidr).trim().split('/')
  const ipInt = ipToInt(ip)
  const netInt = ipToInt(netStr)
  if (ipInt === null || netInt === null) return false
  const prefix = prefixStr === undefined ? 32 : Number(prefixStr)
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false
  if (prefix === 0) return true
  const mask = (0xffffffff << (32 - prefix)) >>> 0
  return (ipInt & mask) === (netInt & mask)
}
