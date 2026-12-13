import React from 'react';

export default class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, error: null };
  }

  static getDerivedStateFromError(error) {
    return { hasError: true, error };
  }

  componentDidCatch(error, info) {
    console.error('Hermes UI crashed:', error, info);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div
          role="alert"
          style={{
            minHeight: '100vh',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            padding: '2rem',
            color: 'var(--text-primary, #e8ece9)'
          }}
        >
          <div
            style={{
              maxWidth: '520px',
              width: '100%',
              background: 'var(--panel-bg, #111615)',
              border: '1px solid var(--error-line, rgba(224, 92, 71, 0.4))',
              borderRadius: '14px',
              padding: '1.75rem',
              display: 'flex',
              flexDirection: 'column',
              gap: '1rem',
              boxShadow: '0 16px 40px rgba(0, 0, 0, 0.5)'
            }}
          >
            <h2 style={{ margin: 0, color: 'var(--error, #e05c47)' }}>
              Hermes UI Render Error
            </h2>
            <p style={{ margin: 0, fontSize: '0.9rem', color: 'var(--text-secondary, #8ea199)', lineHeight: 1.5 }}>
              An unexpected interface error occurred. Your cryptographic backend state was preserved.
            </p>
            <pre
              style={{
                margin: 0,
                padding: '0.75rem',
                borderRadius: '8px',
                background: 'var(--surface-2, #19201e)',
                border: '1px solid var(--panel-border, #253029)',
                fontSize: '0.78rem',
                fontFamily: 'var(--font-mono, monospace)',
                color: 'var(--text-primary, #e8ece9)',
                whiteSpace: 'pre-wrap',
                wordBreak: 'break-word',
                maxHeight: '180px',
                overflowY: 'auto'
              }}
            >
              {this.state.error?.message || String(this.state.error || 'Unknown error')}
            </pre>
            <button
              type="button"
              onClick={() => window.location.reload()}
              style={{ alignSelf: 'flex-start' }}
            >
              Reload Interface
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
