/*!
 * 萝莉加密器 · Loli Cipher
 * 数字 / 大小写字母 / 其他 BMP 字符 的可逆趣味编码。
 *
 * 仅供娱乐：这是替换/编码，不是密码学意义上的安全加密。
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.LoliCipher = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // 三个基本串
  const DIGIT_BASE = '萝莉最棒啦'; // 5 字，对应数字 0~9
  const UPPER_BASE = '萝莉天下第一'; // 6 字，对应 A~Z
  const LOWER_BASE = '萝莉世界第一'; // 6 字，对应 a~z

  // 0-based（已确认以“按顺序对应数字 0~9”的文字为准）：
  // 0 = 鞍马小春 … 9 = 丹花伊吹。
  // 因此 Unicode 12235（U+2FCB）的密文是
  //   萝莉是国见菜子白雪乃爱白雪乃爱鹰仓杏玲渡边雏见
  // 而不是原始描述里那串按 1-based 手写的名字。
  const NAMES = [
    '鞍马小春', // 0
    '国见菜子', // 1
    '白雪乃爱', // 2
    '鹰仓杏玲', // 3
    '鹰仓杏璃', // 4
    '渡边雏见', // 5
    '风又音里', // 6
    '谷仓芽瑠', // 7
    '空崎日奈', // 8
    '丹花伊吹', // 9
  ];

  // 大写 / 小写每 6 个字母一圈，圈数标记依次为：
  // 第 0 圈无标记，第 1 圈 ~，第 2 圈 ！，第 3 圈 ~！，第 4 圈 ~~！
  const MARKERS = ['', '~', '！', '~！', '~~！'];

  const NAME_PREFIX = '萝莉是';
  const TILDE_ESCAPE = '萝莉！'; // 明文 ~ 的密文
  const BANG_ESCAPE = '好耶！'; // 明文 ！ 的密文

  const NAME_TO_DIGIT = new Map(NAMES.map((name, digit) => [name, digit]));

  /**
   * 把 base 的第 pos 位换成前一位；pos=0 时复制第 2 位。
   * 例：萝莉最棒啦 + pos 0 -> 莉莉最棒啦
   *     萝莉最棒啦 + pos 3 -> 萝莉最最啦
   */
  function replacedAt(base, pos) {
    const chars = Array.from(base);
    chars[pos] = pos === 0 ? chars[1] : chars[pos - 1];
    return chars.join('');
  }

  const DIGIT_PATTERNS = [0, 1, 2, 3, 4].map((pos) => replacedAt(DIGIT_BASE, pos));
  const UPPER_PATTERNS = [0, 1, 2, 3, 4, 5].map((pos) => replacedAt(UPPER_BASE, pos));
  const LOWER_PATTERNS = [0, 1, 2, 3, 4, 5].map((pos) => replacedAt(LOWER_BASE, pos));

  const DIGIT_PATTERN_TO_POS = new Map(DIGIT_PATTERNS.map((pattern, pos) => [pattern, pos]));
  const UPPER_PATTERN_TO_POS = new Map(UPPER_PATTERNS.map((pattern, pos) => [pattern, pos]));
  const LOWER_PATTERN_TO_POS = new Map(LOWER_PATTERNS.map((pattern, pos) => [pattern, pos]));

  class CipherError extends Error {
    constructor(message, position) {
      super(message);
      this.name = 'CipherError';
      this.position = typeof position === 'number' ? position : 0;
    }
  }

  /** BMP 标量值：0~0xFFFF 且不是 UTF-16 代理项。 */
  function isBmpScalar(codePoint) {
    return (
      Number.isInteger(codePoint) &&
      codePoint >= 0 &&
      codePoint <= 0xffff &&
      !(codePoint >= 0xd800 && codePoint <= 0xdfff)
    );
  }

  /** 数字 0~9：位置 = d % 5，末尾补 floor(d / 5) 个 ~。 */
  function encodeDigit(digit) {
    const pos = digit % 5;
    const tildes = Math.floor(digit / 5);
    return DIGIT_PATTERNS[pos] + '~'.repeat(tildes);
  }

  /** 大写字母：A=0 … Z=25，每 6 个一圈。 */
  function encodeUpper(index) {
    return UPPER_PATTERNS[index % 6] + MARKERS[Math.floor(index / 6)];
  }

  /** 小写字母：a=0 … z=25，每 6 个一圈。 */
  function encodeLower(index) {
    return LOWER_PATTERNS[index % 6] + MARKERS[Math.floor(index / 6)];
  }

  /** 其他 BMP 字符：萝莉是 + 5 个名字（十进制补足 5 位）。 */
  function encodeOther(codePoint) {
    const digits = String(codePoint).padStart(5, '0');
    let out = NAME_PREFIX;
    for (let i = 0; i < 5; i++) {
      out += NAMES[Number(digits[i])];
    }
    return out;
  }

  /**
   * 加密。
   * @param {string} text 明文（仅支持 BMP 字符；非 BMP / 孤立代理项会抛 CipherError）
   * @returns {string} 密文
   */
  function encrypt(text) {
    if (typeof text !== 'string') {
      // @@UI_TEXT@@
      throw new TypeError('encrypt() 需要字符串参数');
    }

    const out = [];
    let charIndex = 0;

    for (const ch of text) {
      const cp = ch.codePointAt(0);

      if (cp > 0xffff) {
        // @@UI_TEXT@@
        throw new CipherError(`不支持非 BMP 字符（U+${cp.toString(16).toUpperCase()}），请改用 BMP 范围内的字符`, charIndex);
      }
      if (cp >= 0xd800 && cp <= 0xdfff) {
        // @@UI_TEXT@@
        throw new CipherError('不支持孤立的 UTF-16 代理项', charIndex);
      }

      if (ch === '~') {
        out.push(TILDE_ESCAPE);
      } else if (ch === '！') {
        out.push(BANG_ESCAPE);
      } else if (cp >= 0x30 && cp <= 0x39) {
        out.push(encodeDigit(cp - 0x30));
      } else if (cp >= 0x41 && cp <= 0x5a) {
        out.push(encodeUpper(cp - 0x41));
      } else if (cp >= 0x61 && cp <= 0x7a) {
        out.push(encodeLower(cp - 0x61));
      } else {
        out.push(encodeOther(cp));
      }

      charIndex++;
    }

    return out.join('');
  }

  function fail(message, position) {
    throw new CipherError(message, position);
  }

  /**
   * 解密。
   * 合法密文本身不含空白字符；为了粘贴方便，会忽略输入中的空白。
   * @param {string} cipher 密文
   * @returns {string} 明文
   */
  function decrypt(cipher) {
    if (typeof cipher !== 'string') {
      // @@UI_TEXT@@
      throw new TypeError('decrypt() 需要字符串参数');
    }

    const s = cipher.replace(/\s+/g, '');
    const out = [];
    const n = s.length;
    let i = 0;

    while (i < n) {
      const ch = s[i];

      // 1) 明文“！”的转义：好耶！
      if (ch === '好') {
        if (s.startsWith(BANG_ESCAPE, i)) {
          out.push('！');
          i += BANG_ESCAPE.length;
          continue;
        }
        // @@UI_TEXT@@
        fail('以“好”开头的片段不是完整的“好耶！”转义', i);
      }

      // 2) 名字块：萝莉是 + 5 个名字，共 23 字
      if (s.startsWith(NAME_PREFIX, i)) {
        if (i + 23 > n) {
          // @@UI_TEXT@@
          fail('名字块不完整：需要“萝莉是”加 5 个名字，共 23 个字符', i);
        }

        let digits = '';
        for (let j = 0; j < 5; j++) {
          const start = i + NAME_PREFIX.length + j * 4;
          const name = s.slice(start, start + 4);
          const digit = NAME_TO_DIGIT.get(name);
          if (digit === undefined) {
            // @@UI_TEXT@@
            fail(`第 ${j + 1} 个名字无法识别：“${name}”`, start);
          }
          digits += digit;
        }

        const codePoint = parseInt(digits, 10);
        if (!isBmpScalar(codePoint)) {
          // @@UI_TEXT@@
          fail(`Unicode 码 ${codePoint} 不是合法的 BMP 字符`, i);
        }

        out.push(String.fromCodePoint(codePoint));
        i += 23;
        continue;
      }

      // 3) 明文“~”的转义：萝莉！
      if (s.startsWith(TILDE_ESCAPE, i)) {
        out.push('~');
        i += TILDE_ESCAPE.length;
        continue;
      }

      // 4) 数字 / 大写 / 小写
      if (ch === '萝' || ch === '莉') {
        const third = s[i + 2];
        let category = null;

        if (third === '最') {
          category = 'digit';
        } else if (third === '天') {
          category = 'upper';
        } else if (third === '世') {
          category = 'lower';
        } else if (third === '莉') {
          // 位置 2 的特例：第 3 字都是“莉”，用第 4 字区分。
          const fourth = s[i + 3];
          if (fourth === '棒') category = 'digit';
          else if (fourth === '下') category = 'upper';
          else if (fourth === '界') category = 'lower';
          else {
            // @@UI_TEXT@@
            fail(`无法识别的码字第 4 个字符：“${fourth === undefined ? '（结尾）' : fourth}”`, i + 3);
          }
        } else {
          // @@UI_TEXT@@
          fail(`无法识别的码字第 3 个字符：“${third === undefined ? '（结尾）' : third}”`, i + 2);
        }

        if (category === 'digit') {
          const chunk = s.slice(i, i + 5);
          const pos = DIGIT_PATTERN_TO_POS.get(chunk);
          if (pos === undefined) {
            // @@UI_TEXT@@
            fail(`无法识别的数字块：“${chunk}”`, i);
          }

          i += 5;
          let tildes = 0;
          while (s[i] === '~') {
            tildes++;
            i++;
          }
          if (tildes > 1) {
            // @@UI_TEXT@@
            fail('数字块后的“~”过多：0~9 最多只有 1 个', i - tildes);
          }

          out.push(String(pos + 5 * tildes));
          continue;
        }

        const isUpper = category === 'upper';
        const patternMap = isUpper ? UPPER_PATTERN_TO_POS : LOWER_PATTERN_TO_POS;
        const label = isUpper ? '大写' : '小写';
        const chunk = s.slice(i, i + 6);
        const pos = patternMap.get(chunk);
        if (pos === undefined) {
          // @@UI_TEXT@@
          fail(`无法识别的${label}字母块：“${chunk}”`, i);
        }

        i += 6;
        const markerStart = i;
        let cycle = 0;

        if (s[i] === '~') {
          if (s[i + 1] === '~' && s[i + 2] === '！') {
            cycle = 4;
            i += 3;
          } else if (s[i + 1] === '！') {
            cycle = 3;
            i += 2;
          } else if (s[i + 1] === '~') {
            // @@UI_TEXT@@
            fail('非法标记：“~~”后面缺少“！”', i);
          } else {
            cycle = 1;
            i += 1;
          }
        } else if (s[i] === '！') {
          cycle = 2;
          i += 1;
        }

        const index = cycle * 6 + pos;
        if (index > 25) {
          // @@UI_TEXT@@
          fail(`字母序号 ${index} 超出 A~Z / a~z 范围（标记与位置不匹配）`, markerStart);
        }

        out.push(String.fromCharCode((isUpper ? 0x41 : 0x61) + index));
        continue;
      }

      // @@UI_TEXT@@
      fail(`无法识别的字符：“${ch}”`, i);
    }

    return out.join('');
  }

  return {
    encrypt,
    decrypt,
    CipherError,
    NAMES,
    DIGIT_PATTERNS,
    UPPER_PATTERNS,
    LOWER_PATTERNS,
    MARKERS,
  };
});
