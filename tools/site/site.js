// Progressive enhancement for the project site. Without this script every
// link still opens its sample report and every install option is visible.
(() => {
  document.documentElement.classList.add('js');

  // Live preview: template cards, template tabs and the language picker drive one iframe.
  const frame = document.querySelector('[data-viewer-frame]');
  if (frame) {
    const base = frame.dataset.base;
    const names = JSON.parse(frame.dataset.names);
    const langSelect = document.querySelector('[data-viewer-lang]');
    const open = document.querySelector('[data-viewer-open]');
    const nameEl = document.querySelector('[data-viewer-name]');
    const viewer = document.getElementById('viewer');
    const state = { template: 'full', lang: langSelect.value };

    const show = ({ scroll = false } = {}) => {
      const url = `${base}${state.template}.${state.lang}.html`;
      if (!frame.src.endsWith(url.replace(/^(\.\.\/)+/, ''))) frame.src = url;
      open.href = url;
      nameEl.textContent = names[state.template];
      for (const b of document.querySelectorAll('[data-viewer-template]')) b.setAttribute('aria-pressed', String(b.dataset.viewerTemplate === state.template));
      for (const card of document.querySelectorAll('.tcard')) card.toggleAttribute('data-active', card.dataset.template === state.template);
      if (scroll) viewer.scrollIntoView({ block: 'start' });
    };

    for (const link of document.querySelectorAll('[data-preview]')) {
      link.addEventListener('click', (event) => {
        if (event.metaKey || event.ctrlKey || event.shiftKey || event.button !== 0) return;
        event.preventDefault();
        state.template = link.dataset.preview;
        show({ scroll: true });
      });
    }
    for (const button of document.querySelectorAll('[data-viewer-template]')) {
      button.addEventListener('click', () => {
        state.template = button.dataset.viewerTemplate;
        show();
      });
    }
    langSelect.addEventListener('change', () => {
      state.lang = langSelect.value;
      show();
    });
    show();
  }

  // Install tabs (WAI-ARIA tabs pattern: arrow keys move between tabs).
  for (const tabs of document.querySelectorAll('[data-tabs]')) {
    const buttons = [...tabs.querySelectorAll('[role="tab"]')];
    const select = (button, focus) => {
      for (const b of buttons) {
        const selected = b === button;
        b.setAttribute('aria-selected', String(selected));
        b.tabIndex = selected ? 0 : -1;
        document.getElementById(b.getAttribute('aria-controls')).toggleAttribute('data-inactive', !selected);
      }
      if (focus) button.focus();
    };
    buttons.forEach((button, i) => {
      button.addEventListener('click', () => select(button, false));
      button.addEventListener('keydown', (event) => {
        const step = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
        if (step) select(buttons[(i + step + buttons.length) % buttons.length], true);
        if (event.key === 'Home') select(buttons[0], true);
        if (event.key === 'End') select(buttons[buttons.length - 1], true);
      });
    });
  }

  // Copy buttons on code blocks.
  const { copyLabel, copiedLabel } = document.body.dataset;
  if (navigator.clipboard) {
    for (const block of document.querySelectorAll('[data-copy]')) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'copy';
      button.textContent = copyLabel;
      button.addEventListener('click', async () => {
        try {
          await navigator.clipboard.writeText(block.querySelector('code').textContent);
          button.textContent = copiedLabel;
          button.setAttribute('data-done', '');
          setTimeout(() => {
            button.textContent = copyLabel;
            button.removeAttribute('data-done');
          }, 1600);
        } catch {
          // Clipboard refused (permissions): the text is still selectable by hand.
        }
      });
      block.append(button);
    }
  }
})();
