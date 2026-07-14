// 전체 채팅 — 수신 메시지는 textContent로만 삽입하여 DOM 기반 XSS 차단
(function () {
  var socket = io();
  var messages = document.getElementById('messages');
  var input = document.getElementById('chat_input');
  var sendBtn = document.getElementById('chat_send');

  function appendLine(who, text, cls) {
    var item = document.createElement('li');
    if (cls) item.className = cls;
    if (who) {
      var whoSpan = document.createElement('span');
      whoSpan.className = 'who';
      whoSpan.textContent = who;
      item.appendChild(whoSpan);
      item.appendChild(document.createTextNode(': ' + text));
    } else {
      item.textContent = text;
    }
    messages.appendChild(item);
    messages.scrollTop = messages.scrollHeight;
  }

  socket.on('message', function (data) {
    appendLine(data.username, data.message);
  });
  socket.on('error_message', function (data) {
    appendLine(null, data.error, 'system');
  });

  function sendMessage() {
    var message = input.value.trim();
    if (!message) return;
    socket.emit('send_message', { message: message });
    input.value = '';
  }

  sendBtn.addEventListener('click', sendMessage);
  input.addEventListener('keydown', function (e) {
    if (e.key === 'Enter') sendMessage();
  });
  messages.scrollTop = messages.scrollHeight;
})();
