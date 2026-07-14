// 1:1 채팅 — 방 참가는 서버가 세션 기준으로 검증, 렌더링은 textContent만 사용
(function () {
  var dm = document.getElementById('dm');
  var peerId = dm.dataset.peerId;
  var myId = dm.dataset.myId;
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

  socket.on('connect', function () {
    socket.emit('join_dm', { peer_id: peerId });
  });
  socket.on('dm_message', function (data) {
    appendLine(data.username, data.message, data.sender_id === myId ? 'mine' : '');
  });
  socket.on('error_message', function (data) {
    appendLine(null, data.error, 'system');
  });

  function sendMessage() {
    var message = input.value.trim();
    if (!message) return;
    socket.emit('dm_message', { peer_id: peerId, message: message });
    input.value = '';
  }

  sendBtn.addEventListener('click', sendMessage);
  input.addEventListener('keydown', function (e) {
    if (e.key === 'Enter') sendMessage();
  });
  messages.scrollTop = messages.scrollHeight;
})();
