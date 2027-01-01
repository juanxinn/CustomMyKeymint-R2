/**
 * Brand display names and capsule colors for Keybox catalogue entries.
 *
 * Ported from RootToolbox's `RkpBrandCatalog`: matching ignores case and
 * tolerates full company names such as `Xiaomi Communications Co., Ltd.`.
 * Unknown manufacturers keep a neutral fallback color.
 */

export interface BrandBadge {
  name: string
  color: string
}

interface BrandSpec {
  id: string
  name: string
  color: string
  aliases: string[]
}

const FALLBACK_COLOR = '#607D8B'

const SPECS: BrandSpec[] = [
  { id: 'xiaomi', name: 'Xiaomi', color: '#FF6900', aliases: ['xiaomi', 'redmi', 'poco', 'black shark', 'blackshark'] },
  { id: 'oneplus', name: 'OnePlus', color: '#EB0028', aliases: ['oneplus', 'one plus'] },
  { id: 'nubia', name: 'Nubia', color: '#C026D3', aliases: ['nubia'] },
  { id: 'oppo', name: 'OPPO', color: '#009B5F', aliases: ['oppo'] },
  { id: 'vivo', name: 'vivo', color: '#415FFF', aliases: ['vivo'] },
  { id: 'iqoo', name: 'iQOO', color: '#FF9000', aliases: ['iqoo'] },
  { id: 'realme', name: 'Realme', color: '#E7AE00', aliases: ['realme'] },
  { id: 'honor', name: 'HONOR', color: '#00A9F2', aliases: ['honor'] },
  { id: 'huawei', name: 'Huawei', color: '#C7000B', aliases: ['huawei'] },
  { id: 'meizu', name: 'Meizu', color: '#1E88E5', aliases: ['meizu'] },
  { id: 'zte', name: 'ZTE', color: '#0071CE', aliases: ['zte', 'zhongxing'] },
  { id: 'lenovo', name: 'Lenovo', color: '#E2231A', aliases: ['lenovo'] },
  { id: 'tcl', name: 'TCL', color: '#D90429', aliases: ['tcl'] },
  { id: 'coolpad', name: 'Coolpad', color: '#B8002E', aliases: ['coolpad', 'yulong'] },
  { id: 'gionee', name: 'Gionee', color: '#FF6B00', aliases: ['gionee'] },
  { id: 'smartisan', name: 'Smartisan', color: '#5A6472', aliases: ['smartisan', 'nut'] },
  { id: 'blackview', name: 'Blackview', color: '#2F6FED', aliases: ['blackview'] },
  { id: 'doogee', name: 'Doogee', color: '#2C6ECB', aliases: ['doogee'] },
  { id: 'ulefone', name: 'Ulefone', color: '#FFC600', aliases: ['ulefone'] },
  { id: 'oukitel', name: 'Oukitel', color: '#F28101', aliases: ['oukitel'] },
  { id: 'umidigi', name: 'UMIDIGI', color: '#7C4DFF', aliases: ['umidigi'] },
  { id: 'cubot', name: 'Cubot', color: '#D6457A', aliases: ['cubot'] },
  { id: 'agm', name: 'AGM', color: '#2FA84F', aliases: ['agm'] },
  { id: 'wiko', name: 'Wiko', color: '#00B3E6', aliases: ['wiko'] },
  { id: 'lava', name: 'Lava', color: '#D7263D', aliases: ['lava'] },
  { id: 'micromax', name: 'Micromax', color: '#E65100', aliases: ['micromax'] },
  { id: 'samsung', name: 'Samsung', color: '#1F45C8', aliases: ['samsung'] },
  { id: 'google', name: 'Google', color: '#4285F4', aliases: ['google', 'pixel'] },
  { id: 'motorola', name: 'Motorola', color: '#0091FF', aliases: ['motorola', 'moto'] },
  { id: 'nothing', name: 'Nothing', color: '#D71921', aliases: ['nothing'] },
  { id: 'asus', name: 'ASUS', color: '#0A5FC0', aliases: ['asus', 'asustek', 'asus computer'] },
  { id: 'sony', name: 'Sony', color: '#5B6774', aliases: ['sony'] },
  { id: 'htc', name: 'HTC', color: '#00B398', aliases: ['htc'] },
  { id: 'lg', name: 'LG', color: '#C2185B', aliases: ['lg', 'lg electronics'] },
  { id: 'nokia', name: 'Nokia', color: '#1B5FD1', aliases: ['nokia', 'hmd'] },
  { id: 'sharp', name: 'Sharp', color: '#E8382F', aliases: ['sharp'] },
  { id: 'fujitsu', name: 'Fujitsu', color: '#D7002C', aliases: ['fujitsu'] },
  { id: 'kyocera', name: 'Kyocera', color: '#C8102E', aliases: ['kyocera'] },
  { id: 'fairphone', name: 'Fairphone', color: '#1E8E5A', aliases: ['fairphone'] },
  { id: 'infinix', name: 'Infinix', color: '#00A88F', aliases: ['infinix'] },
  { id: 'tecno', name: 'TECNO', color: '#0067B1', aliases: ['tecno'] },
  { id: 'itel', name: 'itel', color: '#E85D04', aliases: ['itel'] },
  { id: 'alcatel', name: 'Alcatel', color: '#0096D6', aliases: ['alcatel'] },
  { id: 'essential', name: 'Essential', color: '#00B0B9', aliases: ['essential'] },
  { id: 'razer', name: 'Razer', color: '#3FCB25', aliases: ['razer'] },
  { id: 'panasonic', name: 'Panasonic', color: '#0B6CC4', aliases: ['panasonic'] },
  { id: 'nec', name: 'NEC', color: '#2B3FD6', aliases: ['nec'] },
  { id: 'casio', name: 'Casio', color: '#0075C2', aliases: ['casio'] },
  { id: 'polaroid', name: 'Polaroid', color: '#E5007D', aliases: ['polaroid'] },
  { id: 'blu', name: 'BLU', color: '#0057FF', aliases: ['blu'] },
  { id: 'qualcomm', name: 'Qualcomm', color: '#3253DC', aliases: ['qualcomm', 'qti'] },
  { id: 'mediatek', name: 'MediaTek', color: '#D7272E', aliases: ['mediatek', 'mtk'] },
  { id: 'unisoc', name: 'Unisoc', color: '#0072C6', aliases: ['unisoc', 'spreadtrum'] },
]

function normalize(text: string): string {
  return text.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim()
}

function matches(normalized: string, alias: string): boolean {
  if (!alias) return false
  if (alias.includes(' ')) return normalized.includes(alias)
  if (alias.length <= 3) return normalized.split(' ').includes(alias)
  return normalized.includes(alias)
}

export function resolveBrand(raw: string): BrandBadge | null {
  const cleaned = raw.replace(/[\u0000-\u001f\u007f]/g, '').trim()
  if (!cleaned) return null
  const normalized = normalize(cleaned)
  if (!normalized) return null
  for (const spec of SPECS) {
    if (spec.aliases.some(alias => matches(normalized, alias))) {
      return { name: spec.name, color: spec.color }
    }
  }
  return { name: cleaned.slice(0, 24).trim(), color: FALLBACK_COLOR }
}

/** Translucent capsule background derived from a hex color. */
export function brandBackground(color: string): string {
  const value = color.replace('#', '')
  if (value.length !== 6) return 'rgba(96, 125, 139, 0.16)'
  const red = Number.parseInt(value.slice(0, 2), 16)
  const green = Number.parseInt(value.slice(2, 4), 16)
  const blue = Number.parseInt(value.slice(4, 6), 16)
  return `rgba(${red}, ${green}, ${blue}, 0.16)`
}
