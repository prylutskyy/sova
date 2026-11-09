// @vitest-environment happy-dom
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { ChatChannelMonitor } from '../../../src/heuristics/chat-channel';
import { ChatSessionState } from '../../../src/heuristics/chat-session-state';

describe('ChatChannelMonitor: False Positive Immunity & Structural Filtering', () => {
  beforeEach(() => {
    document.body.innerHTML = '';
    ChatChannelMonitor.destroy();
    ChatSessionState.reset();
  });

  afterEach(() => {
    ChatChannelMonitor.destroy();
    ChatSessionState.reset();
  });

  it('does NOT scan bare list items (li) from Wikipedia or article pages as chat messages', () => {
    ChatChannelMonitor.init('uk.wikipedia.org', () => {});

    document.body.innerHTML = `
      <div class="mw-parser-output">
        <h1>Стаття про платіжні системи</h1>
        <ul>
          <li>Оплата через картку вимагає введення номеру та CVV коду.</li>
          <li>Для отримання коштів перейдіть на безпечний сайт банку.</li>
          <li>Військова техніка та спостережні пункти охороняються законом.</li>
        </ul>
      </div>
    `;

    ChatChannelMonitor.scanContainer(document.body);

    expect(ChatSessionState.getRecentMessages()).toHaveLength(0);
    expect(ChatChannelMonitor.extractDialogueFromDOM()).toEqual([]);
  });

  it('does NOT scan data tables or grids with role="row" as chat messages', () => {
    ChatChannelMonitor.init('bank-portal.example.com', () => {});

    document.body.innerHTML = `
      <div role="grid" class="data-table">
        <div role="row" class="row-item">
          <span>Транзакція #12345</span>
          <span>Отримання коштів: 1500 грн</span>
        </div>
        <div role="row" class="row-item">
          <span>Транзакція #12346</span>
          <span>Переказ на картку виконано</span>
        </div>
      </div>
    `;

    ChatChannelMonitor.scanContainer(document.body);

    expect(ChatSessionState.getRecentMessages()).toHaveLength(0);
    expect(ChatChannelMonitor.extractDialogueFromDOM()).toEqual([]);
  });

  it('does NOT treat layout paragraphs with .text-left as incoming chat messages', () => {
    ChatChannelMonitor.init('news-site.ua', () => {});

    document.body.innerHTML = `
      <main class="content-body">
        <p class="text-left">
          Шахраї розсилають повідомлення: Отримайте виплату за посиланням https://fake-pay.test.
        </p>
        <div class="has-text-left">
          Новини фінансового сектору та правила безпеки у 2026 році.
        </div>
      </main>
    `;

    ChatChannelMonitor.scanContainer(document.body);

    expect(ChatSessionState.getRecentMessages()).toHaveLength(0);
    expect(ChatChannelMonitor.extractDialogueFromDOM()).toEqual([]);
  });

  it('correctly scans messages when enclosed in a legitimate chat container (.messages)', () => {
    ChatChannelMonitor.init('any-site.com', () => {});

    document.body.innerHTML = `
      <div class="chat-wrapper">
        <div class="messages">
          <div class="has-text-left">
            <span class="tag">Доброго дня! Чи можна оформити доставку?</span>
          </div>
          <div class="has-text-right">
            <span class="tag">Так, звичайно, відправлю сьогодні.</span>
          </div>
        </div>
      </div>
    `;

    ChatChannelMonitor.scanContainer(document.body);

    const messages = ChatSessionState.getRecentMessages();
    expect(messages).toHaveLength(2);
    expect(messages[0].direction).toBe('inbound');
    expect(messages[0].rawText).toContain('Доброго дня');
    expect(messages[1].direction).toBe('outbound');
    expect(messages[1].rawText).toContain('відправлю сьогодні');

    const dialogue = ChatChannelMonitor.extractDialogueFromDOM();
    expect(dialogue).toHaveLength(2);
    expect(dialogue[0]).toContain('[Співрозмовник]:');
    expect(dialogue[1]).toContain('[Ви]:');
  });

  it('correctly scans messages on monitored platforms (OLX) even with custom message rows', () => {
    ChatChannelMonitor.init('www.olx.ua', () => {});

    document.body.innerHTML = `
      <div class="conversation-container">
        <div data-testid="received-message">
          <p>Я оплатив замовлення через OLX Доставку. Підтвердіть отримання.</p>
        </div>
        <div data-testid="sent-message">
          <p>Добре, зараз перевірю в особистому кабінеті.</p>
        </div>
      </div>
    `;

    ChatChannelMonitor.scanContainer(document.body);

    const messages = ChatSessionState.getRecentMessages();
    expect(messages).toHaveLength(2);
    expect(messages[0].direction).toBe('inbound');
    expect(messages[0].rawText).toContain('оплатив замовлення');
    expect(messages[1].direction).toBe('outbound');
    expect(messages[1].rawText).toContain('зараз перевірю');
  });

  it('batches MutationObserver micro-mutations without redundant synchronous scans', async () => {
    document.body.innerHTML = '<div class="chat-thread"></div>';
    const lureCallback = vi.fn();
    ChatChannelMonitor.init('p2p-chat.test', lureCallback);

    const thread = document.querySelector('.chat-thread')!;

    // Rapidly append 5 DOM elements (simulating streaming or batch DOM mutation)
    for (let i = 1; i <= 5; i++) {
      const msg = document.createElement('div');
      msg.className = 'msg received';
      msg.textContent = `Повідомлення тестове номер #${i}`;
      thread.appendChild(msg);
    }

    // Wait for Happy-DOM MutationObserver and microtask queue to process
    await new Promise((resolve) => setTimeout(resolve, 20));

    const messages = ChatSessionState.getRecentMessages();
    expect(messages.length).toBe(5);
  });
});
