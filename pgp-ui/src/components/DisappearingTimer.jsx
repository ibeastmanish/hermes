import React, { useState, useEffect, useRef } from 'react';
import { Flame } from 'lucide-react';

/**
 * Format remaining seconds into a compact human-readable string.
 */
function formatTimeLeft(seconds) {
  if (seconds <= 0) return '0s';
  if (seconds >= 3600) {
    const h = Math.floor(seconds / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    return `${h}h${m > 0 ? ` ${m}m` : ''}`;
  }
  if (seconds >= 60) {
    const m = Math.floor(seconds / 60);
    const s = seconds % 60;
    return `${m}m ${s}s`;
  }
  return `${seconds}s`;
}

/**
 * DisappearingTimer: Real-time countdown and progressive burn indicator
 * for ephemeral/self-destructing messages.
 */
export default function DisappearingTimer({ burnAt, ttl, onBurn }) {
  const [timeLeft, setTimeLeft] = useState(() => {
    return Math.max(0, Math.ceil((burnAt - Date.now()) / 1000));
  });
  const [isBurning, setIsBurning] = useState(false);
  const burnTriggeredRef = useRef(false);

  useEffect(() => {
    const checkTimer = () => {
      const remaining = Math.max(0, Math.ceil((burnAt - Date.now()) / 1000));
      setTimeLeft(remaining);

      if (remaining <= 0 && !burnTriggeredRef.current) {
        burnTriggeredRef.current = true;
        setIsBurning(true);
        // Allow vaporize animation to play before excising from memory
        setTimeout(() => {
          if (onBurn) onBurn();
        }, 380);
      }
    };

    checkTimer();
    const interval = setInterval(checkTimer, 1000);
    return () => clearInterval(interval);
  }, [burnAt, onBurn]);

  // Calculate percentage of life remaining (0 to 100%)
  const percentage = ttl > 0 ? Math.min(100, Math.max(0, (timeLeft / ttl) * 100)) : 0;
  const isUrgent = timeLeft <= 5 && timeLeft > 0;

  return (
    <div className={`disappearing-timer-wrapper ${isUrgent ? 'urgent' : ''} ${isBurning ? 'burning' : ''}`}>
      <span className="burn-indicator" title={`Self-destructs in ${formatTimeLeft(timeLeft)}`}>
        <Flame size={11} className={`burn-flame-icon ${isUrgent ? 'flame-flicker' : ''}`} />
        <span className="burn-countdown">{formatTimeLeft(timeLeft)}</span>
      </span>
      <div className="burn-progress-track">
        <div 
          className="burn-progress-fill" 
          style={{ width: `${percentage}%` }} 
        />
      </div>
    </div>
  );
}
