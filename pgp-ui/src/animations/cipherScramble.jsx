import React, { useState, useEffect, useRef } from 'react';

const CIPHER_GLYPHS = '0123456789abcdefABCDEF!@#$%&*<>[]{}§±‡¶█▓░';

/**
 * ScrambleText: Cryptographic cipher decrypt animation.
 * Rapidly cycles through random glyphs before resolving character-by-character
 * into the decrypted plaintext.
 */
export function ScrambleText({ text, duration = 300, onComplete }) {
  const [displayText, setDisplayText] = useState('');
  const [isDecrypted, setIsDecrypted] = useState(false);
  const animFrameRef = useRef(null);

  useEffect(() => {
    if (!text) {
      setDisplayText('');
      return;
    }

    const length = text.length;
    const startTime = performance.now();
    setIsDecrypted(false);

    const updateFrame = (now) => {
      const elapsed = now - startTime;
      const progress = Math.min(1, elapsed / duration);

      // Number of resolved characters from left to right
      const resolvedCount = Math.floor(progress * length);

      let scrambled = '';
      for (let i = 0; i < length; i++) {
        if (text[i] === ' ' || text[i] === '\n') {
          scrambled += text[i];
        } else if (i < resolvedCount) {
          scrambled += text[i];
        } else {
          // Random cipher glyph
          const randIndex = Math.floor(Math.random() * CIPHER_GLYPHS.length);
          scrambled += CIPHER_GLYPHS[randIndex];
        }
      }

      setDisplayText(scrambled);

      if (progress < 1) {
        animFrameRef.current = requestAnimationFrame(updateFrame);
      } else {
        setDisplayText(text);
        setIsDecrypted(true);
        if (onComplete) onComplete();
      }
    };

    animFrameRef.current = requestAnimationFrame(updateFrame);

    return () => {
      if (animFrameRef.current) cancelAnimationFrame(animFrameRef.current);
    };
  }, [text, duration]);

  return (
    <span
      className={`scramble-text ${isDecrypted ? 'decrypted' : 'scrambling'}`}
      style={{
        fontFamily: isDecrypted ? 'inherit' : 'var(--font-mono, monospace)',
        transition: 'color 0.2s ease',
        color: isDecrypted ? 'inherit' : 'var(--accent, #38d6ac)',
      }}
    >
      {displayText}
    </span>
  );
}

export default ScrambleText;
