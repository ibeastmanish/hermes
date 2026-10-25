import React, { useState, useEffect, useRef, useCallback } from 'react';
import './WelcomeIntro.css';

export default function WelcomeIntro({ onFinish }) {
  const [isClosing, setIsClosing] = useState(false);
  const closingRef = useRef(false);

  const handleFinish = useCallback(() => {
    if (closingRef.current) return;
    closingRef.current = true;
    setIsClosing(true);
    setTimeout(() => {
      if (onFinish) onFinish();
    }, 400);
  }, [onFinish]);

  // Automatically finish when the 1.6s fade completes
  useEffect(() => {
    const timer = setTimeout(() => {
      handleFinish();
    }, 1600);

    const handleKeyDown = () => {
      handleFinish();
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => {
      clearTimeout(timer);
      window.removeEventListener('keydown', handleKeyDown);
    };
  }, [handleFinish]);

  return (
    <div
      className="hermes-intro-overlay"
      data-closing={isClosing ? '' : undefined}
      onClick={handleFinish}
      role="banner"
      aria-label="Hermes"
    >
      <h1 className="hermes-intro-title">Hermes</h1>
    </div>
  );
}
