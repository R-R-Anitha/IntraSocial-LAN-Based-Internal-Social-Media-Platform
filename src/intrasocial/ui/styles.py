"""Responsive, emoji-free CSS styles for IntraSocial Streamlit UI."""

CUSTOM_CSS = """
<style>
    :root {
        --bg-surface: #ffffff;
        --bg-subtle: #f8fafc;
        --border-subtle: #e2e8f0;
        --text-primary: #0f172a;
        --text-muted: #475569;
        --accent: #1d4ed8;
        --accent-soft: #eff6ff;
        --success-bg: #f0fdf4;
        --success-border: #bbf7d0;
    }

    .block-container {
        max-width: 920px;
        padding-top: 1.4rem;
        padding-bottom: 3rem;
        padding-left: 1rem;
        padding-right: 1rem;
    }

    .intra-header {
        border-bottom: 1px solid var(--border-subtle);
        padding-bottom: 0.75rem;
        margin-bottom: 1rem;
    }

    .intra-title {
        font-size: 1.5rem;
        font-weight: 700;
        letter-spacing: -0.02em;
        color: var(--text-primary);
        margin: 0;
    }

    .intra-subtitle {
        font-size: 0.88rem;
        color: var(--text-muted);
        margin-top: 0.2rem;
    }

    .intra-card {
        background: var(--bg-surface);
        border: 1px solid var(--border-subtle);
        border-radius: 10px;
        padding: 1rem 1.1rem;
        margin-bottom: 0.85rem;
        box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
    }

    .intra-card-meta {
        font-size: 0.82rem;
        color: var(--text-muted);
        margin-bottom: 0.35rem;
    }

    .intra-card-title {
        font-size: 1.08rem;
        font-weight: 600;
        color: var(--text-primary);
        margin-bottom: 0.45rem;
    }

    .intra-card-body {
        font-size: 0.95rem;
        line-height: 1.55;
        color: var(--text-primary);
        white-space: pre-wrap;
        word-break: break-word;
    }

    .intra-tag {
        display: inline-block;
        background: var(--accent-soft);
        color: var(--accent);
        border: 1px solid #bfdbfe;
        border-radius: 999px;
        padding: 0.12rem 0.55rem;
        font-size: 0.76rem;
        font-weight: 600;
        margin-right: 0.35rem;
        margin-top: 0.35rem;
    }

    .intra-badge {
        display: inline-block;
        background: #f1f5f9;
        color: #334155;
        border: 1px solid var(--border-subtle);
        border-radius: 6px;
        padding: 0.1rem 0.45rem;
        font-size: 0.75rem;
        font-weight: 600;
    }

    .intra-e2ee-banner {
        background: var(--success-bg);
        border: 1px solid var(--success-border);
        border-radius: 8px;
        padding: 0.65rem 0.85rem;
        font-size: 0.84rem;
        color: #166534;
        margin-bottom: 0.75rem;
    }

    .intra-msg-row {
        border: 1px solid var(--border-subtle);
        border-radius: 8px;
        padding: 0.7rem 0.9rem;
        margin-bottom: 0.55rem;
        background: var(--bg-subtle);
    }

    .intra-msg-mine {
        background: var(--accent-soft);
        border-color: #bfdbfe;
    }

    .intra-fingerprint {
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-size: 0.82rem;
        background: #f8fafc;
        border: 1px solid var(--border-subtle);
        border-radius: 6px;
        padding: 0.4rem 0.6rem;
        word-break: break-all;
    }

    /* Touch-friendly controls and mobile responsiveness */
    .stButton > button, .stFormSubmitButton > button {
        min-height: 42px;
        border-radius: 8px;
        font-weight: 600;
    }

    @media (max-width: 768px) {
        .block-container {
            padding-top: 0.75rem;
            padding-left: 0.65rem;
            padding-right: 0.65rem;
        }
        .intra-title {
            font-size: 1.25rem;
        }
        .intra-card {
            padding: 0.85rem;
        }
        .stButton > button, .stFormSubmitButton > button {
            width: 100%;
        }
    }
</style>
"""
