import { expect } from 'chai'
import { findBox } from '../lib/types/utils'
import { extractPartialStreams } from '../lib/types/jxl'
import { ICNS } from '../lib/types/icns'

describe('Denial of Service protections', function () {
  this.timeout(500)

  describe('findBox (CVE-2025-71329)', () => {
    it('skips past a zero-size non-matching box to find the real target', () => {
      const input = new Uint8Array([
        // Box A: size=0 (BE), name='wxyz' - corrupt, non-matching
        0x00, 0x00, 0x00, 0x00, 0x77, 0x78, 0x79, 0x7a,
        // Box B: size=8 (BE), name='jxlp' - matching
        0x00, 0x00, 0x00, 0x08, 0x6a, 0x78, 0x6c, 0x70,
      ])

      expect(findBox(input, 'jxlp', 0)).to.deep.equal({
        name: 'jxlp',
        offset: 8,
        size: 8,
      })
    })
  })

  describe('extractPartialStreams (CVE-2025-71329)', () => {
    it('stops instead of hanging when the matching box itself has size 0', () => {
      const input = new Uint8Array([
        // size=0 (BE), name='jxlp'
        0x00, 0x00, 0x00, 0x00, 0x6a, 0x78, 0x6c, 0x70,
      ])

      expect(extractPartialStreams(input)).to.deep.equal([])
    })
  })

  describe('ICNS.calculate (CVE-2025-71330)', () => {
    it('stops instead of hanging when an entry declares zero length', () => {
      const input = new Uint8Array([
        // 'icns' magic
        0x69, 0x63, 0x6e, 0x73,
        // fileLength = 16 (BE) - larger than this single entry
        0x00, 0x00, 0x00, 0x10,
        // entry type='ic07', entry length=0 (BE) - the attack field
        0x69, 0x63, 0x30, 0x37, 0x00, 0x00, 0x00, 0x00,
      ])

      const result = ICNS.calculate(input)
      expect(result.images).to.have.lengthOf(1)
    })
  })
})
