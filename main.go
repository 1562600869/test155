package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	opContinuation = 0x0
	opText         = 0x1
	opBinary       = 0x2
	opClose        = 0x8
	opPing         = 0x9
	opPong         = 0xA
)

type WebSocket struct {
	conn net.Conn
	br   *bufio.Reader
	bw   *bufio.Writer
}

func (ws *WebSocket) ReadFrame() (opcode int, payload []byte, err error) {
	header := make([]byte, 2)
	if _, err = io.ReadFull(ws.br, header); err != nil {
		return
	}

	fin := (header[0] & 0x80) != 0
	opcode = int(header[0] & 0x0F)
	masked := (header[1] & 0x80) != 0
	firstLen := int(header[1] & 0x7F)

	if !fin {
		err = fmt.Errorf("fragmented frames not supported")
		return
	}

	var payloadLen uint64
	switch firstLen {
	case 126:
		lenBytes := make([]byte, 2)
		if _, err = io.ReadFull(ws.br, lenBytes); err != nil {
			return
		}
		payloadLen = uint64(lenBytes[0])<<8 | uint64(lenBytes[1])
	case 127:
		lenBytes := make([]byte, 8)
		if _, err = io.ReadFull(ws.br, lenBytes); err != nil {
			return
		}
		payloadLen = uint64(lenBytes[0])<<56 | uint64(lenBytes[1])<<48 |
			uint64(lenBytes[2])<<40 | uint64(lenBytes[3])<<32 |
			uint64(lenBytes[4])<<24 | uint64(lenBytes[5])<<16 |
			uint64(lenBytes[6])<<8 | uint64(lenBytes[7])
	default:
		payloadLen = uint64(firstLen)
	}

	var maskKey []byte
	if masked {
		maskKey = make([]byte, 4)
		if _, err = io.ReadFull(ws.br, maskKey); err != nil {
			return
		}
	}

	if payloadLen > 1024*1024*10 { // 限制最大 10MB
		err = fmt.Errorf("payload too large: %d", payloadLen)
		return
	}

	payload = make([]byte, payloadLen)
	if _, err = io.ReadFull(ws.br, payload); err != nil {
		return
	}

	if masked {
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	}

	return
}

func (ws *WebSocket) WriteFrame(opcode int, payload []byte) error {
	header := []byte{byte(opcode | 0x80)}

	payloadLen := len(payload)
	switch {
	case payloadLen <= 125:
		header = append(header, byte(payloadLen))
	case payloadLen <= 65535:
		header = append(header, 126, byte(payloadLen>>8), byte(payloadLen))
	default:
		header = append(header, 127, 0, 0, 0, 0, byte(payloadLen>>24), byte(payloadLen>>16), byte(payloadLen>>8), byte(payloadLen))
	}

	if _, err := ws.bw.Write(header); err != nil {
		return err
	}
	if _, err := ws.bw.Write(payload); err != nil {
		return err
	}
	return ws.bw.Flush()
}

func (ws *WebSocket) Close() {
	ws.WriteFrame(opClose, nil)
	ws.conn.Close()
}

type User struct {
	ID     string
	Color  string
	WS     *WebSocket
	RoomID string
}

type DrawOperation struct {
	Type     string      `json:"type"`
	UserID   string      `json:"userId"`
	Data     interface{} `json:"data"`
	OpID     string      `json:"opId,omitempty"`
	IsUndo   bool        `json:"isUndo,omitempty"`
	UndoOpID string      `json:"undoOpId,omitempty"`
}

type CursorPosition struct {
	UserID string  `json:"userId"`
	Color  string  `json:"color"`
	X      float64 `json:"x"`
	Y      float64 `json:"y"`
}

type Room struct {
	ID          string
	Users       map[string]*User
	Operations  []DrawOperation
	Cursors     map[string]CursorPosition
	mu          sync.RWMutex
}

var (
	rooms = make(map[string]*Room)
	roomsMu sync.RWMutex
)

func getRoom(roomID string) *Room {
	roomsMu.Lock()
	defer roomsMu.Unlock()
	if room, ok := rooms[roomID]; ok {
		return room
	}
	room := &Room{
		ID:         roomID,
		Users:      make(map[string]*User),
		Operations: make([]DrawOperation, 0),
		Cursors:    make(map[string]CursorPosition),
	}
	rooms[roomID] = room
	return room
}

func (r *Room) Broadcast(msg []byte, excludeUserID string) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, user := range r.Users {
		if user.ID != excludeUserID {
			user.WS.WriteFrame(opText, msg)
		}
	}
}

func (r *Room) AddUser(user *User) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Users[user.ID] = user
}

func (r *Room) RemoveUser(userID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.Users, userID)
	delete(r.Cursors, userID)
}

func generateUserColor() string {
	colors := []string{"#FF6B6B", "#4ECDC4", "#45B7D1", "#96CEB4", "#FFEAA7", "#DDA0DD", "#98D8C8", "#F7DC6F"}
	return colors[time.Now().UnixNano()%int64(len(colors))]
}

func handleWebSocket(w http.ResponseWriter, r *http.Request) {
	roomID := r.URL.Query().Get("room")
	if roomID == "" {
		roomID = "default"
	}

	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		http.Error(w, "Missing Sec-WebSocket-Key", http.StatusBadRequest)
		return
	}

	acceptKey := computeAcceptKey(key)

	h, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Hijacking not supported", http.StatusInternalServerError)
		return
	}

	conn, brw, err := h.Hijack()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	response := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + acceptKey + "\r\n\r\n"

	brw.WriteString(response)
	brw.Flush()

	ws := &WebSocket{
		conn: conn,
		br:   brw.Reader,
		bw:   brw.Writer,
	}

	userID := fmt.Sprintf("%d", time.Now().UnixNano())
	userColor := generateUserColor()
	user := &User{
		ID:     userID,
		Color:  userColor,
		WS:     ws,
		RoomID: roomID,
	}

	room := getRoom(roomID)
	room.AddUser(user) // 先加入订阅列表，确保历史发完后的新广播不会漏接

	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				ws.WriteFrame(opPing, nil)
			}
		}
	}()

	room.mu.RLock()
	historyOps := make([]DrawOperation, len(room.Operations))
	copy(historyOps, room.Operations)
	room.mu.RUnlock()

	initMsg, _ := json.Marshal(map[string]interface{}{
		"type":       "init",
		"userId":     userID,
		"userColor":  userColor,
		"operations": historyOps,
	})
	ws.WriteFrame(opText, initMsg)

	defer func() {
		room.RemoveUser(userID)
		ws.Close()
		cursorMsg, _ := json.Marshal(map[string]interface{}{
			"type":   "cursorLeave",
			"userId": userID,
		})
		room.Broadcast(cursorMsg, userID)
	}()

	for {
		opcode, payload, err := ws.ReadFrame()
		if err != nil {
			break
		}

		switch opcode {
		case opText:
			var msg map[string]interface{}
			if err := json.Unmarshal(payload, &msg); err != nil {
				continue
			}

			msgType, _ := msg["type"].(string)

			switch msgType {
			case "draw":
				var op DrawOperation
				if err := json.Unmarshal(payload, &op); err != nil {
					continue
				}
				op.UserID = userID

				room.mu.Lock()
				room.Operations = append(room.Operations, op)
				room.mu.Unlock()

				room.Broadcast(payload, userID)

			case "undo":
				var undoMsg map[string]interface{}
				if err := json.Unmarshal(payload, &undoMsg); err != nil {
					continue
				}
				undoOpID, _ := undoMsg["opId"].(string)
				// 兼容旧格式
				if undoOpID == "" {
					undoOpID, _ = undoMsg["undoOpId"].(string)
				}

				room.mu.Lock()
				// 从历史列表删除该操作
				newOps := make([]DrawOperation, 0, len(room.Operations))
				for _, op := range room.Operations {
					if op.OpID != undoOpID || op.UserID != userID {
						newOps = append(newOps, op)
					}
				}
				room.Operations = newOps
				room.mu.Unlock()

				// 广播撤销消息给其他用户
				undoBroadcast, _ := json.Marshal(map[string]interface{}{
					"type": "undo",
					"opId": undoOpID,
				})
				room.Broadcast(undoBroadcast, userID)

			case "cursor":
				var cursor CursorPosition
				if err := json.Unmarshal(payload, &cursor); err != nil {
					continue
				}
				cursor.UserID = userID
				cursor.Color = userColor

				room.mu.Lock()
				room.Cursors[userID] = cursor
				room.mu.Unlock()

				room.Broadcast(payload, userID)
			}

		case opPing:
			ws.WriteFrame(opPong, payload)
		case opPong:
		case opClose:
			return
		}
	}
}

func computeAcceptKey(key string) string {
	const guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	h := sha1.New()
	h.Write([]byte(key + guid))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func serveIndex(w http.ResponseWriter, r *http.Request) {
	html := `<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>实时协作白板</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { 
            font-family: Arial, sans-serif; 
            overflow: hidden;
            background: #f0f0f0;
        }
        #toolbar {
            position: fixed;
            top: 10px;
            left: 10px;
            background: white;
            padding: 15px;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            z-index: 100;
            display: flex;
            gap: 10px;
            align-items: center;
            flex-wrap: wrap;
            max-width: 600px;
        }
        .tool-btn {
            padding: 8px 12px;
            border: 1px solid #ddd;
            background: #fff;
            border-radius: 4px;
            cursor: pointer;
            font-size: 14px;
        }
        .tool-btn.active {
            background: #45B7D1;
            color: white;
            border-color: #45B7D1;
        }
        .tool-btn:hover {
            background: #e8f4f8;
        }
        .tool-btn.active:hover {
            background: #3aa8c0;
        }
        #colorPicker {
            width: 40px;
            height: 30px;
            border: none;
            cursor: pointer;
        }
        #lineWidth {
            width: 60px;
            padding: 4px;
        }
        #textInput {
            padding: 4px 8px;
            border: 1px solid #ddd;
            border-radius: 4px;
        }
        #canvas {
            cursor: crosshair;
            background: white;
        }
        .cursor {
            position: absolute;
            pointer-events: none;
            z-index: 50;
            transform: translate(-50%, -50%);
        }
        .cursor-dot {
            width: 10px;
            height: 10px;
            border-radius: 50%;
        }
        .cursor-label {
            position: absolute;
            top: 12px;
            left: 12px;
            font-size: 12px;
            padding: 2px 6px;
            border-radius: 3px;
            color: white;
            white-space: nowrap;
        }
        #roomInfo {
            position: fixed;
            top: 10px;
            right: 10px;
            background: white;
            padding: 10px 15px;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            z-index: 100;
        }
        #exportBtn {
            background: #96CEB4 !important;
            color: white;
        }
    </style>
</head>
<body>
    <div id="toolbar">
        <button class="tool-btn active" data-tool="pen">画笔</button>
        <button class="tool-btn" data-tool="line">直线</button>
        <button class="tool-btn" data-tool="rect">矩形</button>
        <button class="tool-btn" data-tool="circle">圆形</button>
        <button class="tool-btn" data-tool="text">文字</button>
        <input type="color" id="colorPicker" value="#000000">
        <input type="number" id="lineWidth" min="1" max="50" value="3">
        <input type="text" id="textInput" placeholder="输入文字">
        <button class="tool-btn" id="exportBtn">导出PNG</button>
    </div>
    <div id="roomInfo">
        房间: <span id="roomId">default</span>
    </div>
    <canvas id="canvas"></canvas>

    <script>
        const canvas = document.getElementById('canvas');
        const ctx = canvas.getContext('2d');
        let ws;
        let userId;
        let userColor;
        let currentTool = 'pen';
        let isDrawing = false;
        let startX, startY;
        let currentOpId = null;
        let points = [];
        const remoteCursors = new Map();
        const myOperations = [];

        function resizeCanvas() {
            canvas.width = window.innerWidth;
            canvas.height = window.innerHeight;
            redrawAll();
        }
        window.addEventListener('resize', resizeCanvas);
        resizeCanvas();

        function getRoomId() {
            const hash = window.location.hash.slice(1);
            return hash || 'default';
        }

        function initWebSocket() {
            const roomId = getRoomId();
            document.getElementById('roomId').textContent = roomId;
            
            const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
            ws = new WebSocket(protocol + '//' + window.location.host + '/ws?room=' + roomId);

            ws.onopen = () => console.log('WebSocket connected');
            ws.onclose = () => setTimeout(initWebSocket, 3000);
            
            ws.onmessage = (event) => {
                const msg = JSON.parse(event.data);
                handleMessage(msg);
            };
        }

        function handleMessage(msg) {
            switch(msg.type) {
                case 'init':
                    userId = msg.userId;
                    userColor = msg.userColor;
                    msg.operations.forEach(op => drawOperation(op));
                    break;
                case 'draw':
                    drawOperation(msg);
                    break;
                case 'undo':
                    undoOperation(msg.opId);
                    break;
                case 'cursor':
                    updateRemoteCursor(msg);
                    break;
                case 'cursorLeave':
                    removeRemoteCursor(msg.userId);
                    break;
            }
        }

        const operations = [];

        function drawOperation(op) {
            operations.push(op);
            executeDraw(op);
        }

        function executeDraw(op) {
            ctx.strokeStyle = op.data.color;
            ctx.fillStyle = op.data.color;
            ctx.lineWidth = op.data.lineWidth;
            ctx.lineCap = 'round';
            ctx.lineJoin = 'round';

            switch(op.type) {
                case 'pen':
                    if (op.data.points && op.data.points.length > 1) {
                        ctx.beginPath();
                        ctx.moveTo(op.data.points[0].x, op.data.points[0].y);
                        for (let i = 1; i < op.data.points.length; i++) {
                            ctx.lineTo(op.data.points[i].x, op.data.points[i].y);
                        }
                        ctx.stroke();
                    }
                    break;
                case 'line':
                    ctx.beginPath();
                    ctx.moveTo(op.data.startX, op.data.startY);
                    ctx.lineTo(op.data.endX, op.data.endY);
                    ctx.stroke();
                    break;
                case 'rect':
                    ctx.strokeRect(op.data.x, op.data.y, op.data.width, op.data.height);
                    break;
                case 'circle':
                    ctx.beginPath();
                    ctx.arc(op.data.cx, op.data.cy, op.data.radius, 0, Math.PI * 2);
                    ctx.stroke();
                    break;
                case 'text':
                    ctx.font = op.data.fontSize + 'px Arial';
                    ctx.fillText(op.data.text, op.data.x, op.data.y);
                    break;
            }
        }

        function undoOperation(opId) {
            // 从操作列表中删除该操作
            const index = operations.findIndex(o => o.opId === opId);
            if (index !== -1) {
                operations.splice(index, 1);
            }
            // 从我的操作列表中也删除
            const myIndex = myOperations.indexOf(opId);
            if (myIndex !== -1) {
                myOperations.splice(myIndex, 1);
            }
            // 重绘白板
            redrawAll();
        }

        function redrawAll() {
            ctx.clearRect(0, 0, canvas.width, canvas.height);
            operations.forEach(op => {
                executeDraw(op);
            });
        }

        function generateOpId() {
            return Date.now().toString(36) + Math.random().toString(36).substr(2);
        }

        document.querySelectorAll('.tool-btn[data-tool]').forEach(btn => {
            btn.addEventListener('click', () => {
                document.querySelectorAll('.tool-btn[data-tool]').forEach(b => b.classList.remove('active'));
                btn.classList.add('active');
                currentTool = btn.dataset.tool;
            });
        });

        canvas.addEventListener('mousedown', (e) => {
            isDrawing = true;
            startX = e.clientX;
            startY = e.clientY;
            currentOpId = generateOpId();

            if (currentTool === 'pen') {
                points = [{x: e.clientX, y: e.clientY}];
            } else if (currentTool === 'text') {
                const text = document.getElementById('textInput').value;
                if (text) {
                    sendDraw({
                        type: 'text',
                        x: e.clientX,
                        y: e.clientY,
                        text: text,
                        color: document.getElementById('colorPicker').value,
                        fontSize: 16 + parseInt(document.getElementById('lineWidth').value) * 2
                    });
                }
                isDrawing = false;
            }
        });

        canvas.addEventListener('mousemove', (e) => {
            sendCursor(e.clientX, e.clientY);

            if (!isDrawing) return;

            if (currentTool === 'pen') {
                points.push({x: e.clientX, y: e.clientY});
                ctx.strokeStyle = document.getElementById('colorPicker').value;
                ctx.lineWidth = document.getElementById('lineWidth').value;
                ctx.lineCap = 'round';
                ctx.beginPath();
                ctx.moveTo(points[points.length - 2].x, points[points.length - 2].y);
                ctx.lineTo(e.clientX, e.clientY);
                ctx.stroke();
            } else {
                redrawAll();
                drawPreview(e.clientX, e.clientY);
            }
        });

        canvas.addEventListener('mouseup', (e) => {
            if (!isDrawing) return;
            isDrawing = false;

            if (currentTool === 'pen' && points.length > 1) {
                sendDraw({
                    type: 'pen',
                    points: points,
                    color: document.getElementById('colorPicker').value,
                    lineWidth: document.getElementById('lineWidth').value
                });
            } else if (currentTool === 'line') {
                sendDraw({
                    type: 'line',
                    startX: startX,
                    startY: startY,
                    endX: e.clientX,
                    endY: e.clientY,
                    color: document.getElementById('colorPicker').value,
                    lineWidth: document.getElementById('lineWidth').value
                });
            } else if (currentTool === 'rect') {
                sendDraw({
                    type: 'rect',
                    x: Math.min(startX, e.clientX),
                    y: Math.min(startY, e.clientY),
                    width: Math.abs(e.clientX - startX),
                    height: Math.abs(e.clientY - startY),
                    color: document.getElementById('colorPicker').value,
                    lineWidth: document.getElementById('lineWidth').value
                });
            } else if (currentTool === 'circle') {
                const dx = e.clientX - startX;
                const dy = e.clientY - startY;
                const radius = Math.sqrt(dx * dx + dy * dy);
                sendDraw({
                    type: 'circle',
                    cx: startX,
                    cy: startY,
                    radius: radius,
                    color: document.getElementById('colorPicker').value,
                    lineWidth: document.getElementById('lineWidth').value
                });
            }
        });

        function drawPreview(x, y) {
            ctx.strokeStyle = document.getElementById('colorPicker').value;
            ctx.lineWidth = document.getElementById('lineWidth').value;

            if (currentTool === 'line') {
                ctx.beginPath();
                ctx.moveTo(startX, startY);
                ctx.lineTo(x, y);
                ctx.stroke();
            } else if (currentTool === 'rect') {
                ctx.strokeRect(
                    Math.min(startX, x),
                    Math.min(startY, y),
                    Math.abs(x - startX),
                    Math.abs(y - startY)
                );
            } else if (currentTool === 'circle') {
                const dx = x - startX;
                const dy = y - startY;
                const radius = Math.sqrt(dx * dx + dy * dy);
                ctx.beginPath();
                ctx.arc(startX, startY, radius, 0, Math.PI * 2);
                ctx.stroke();
            }
        }

        function sendDraw(data) {
            const op = {
                type: 'draw',
                opId: currentOpId,
                userId: userId,
                data: data
            };
            operations.push(op);
            myOperations.push(currentOpId);
            ws.send(JSON.stringify(op));
        }

        function sendCursor(x, y) {
            ws.send(JSON.stringify({
                type: 'cursor',
                userId: userId,
                x: x,
                y: y
            }));
        }

        function updateRemoteCursor(cursor) {
            let el = remoteCursors.get(cursor.userId);
            if (!el) {
                el = document.createElement('div');
                el.className = 'cursor';
                el.innerHTML = 
                    '<div class="cursor-dot" style="background:' + cursor.color + '"></div>' +
                    '<div class="cursor-label" style="background:' + cursor.color + '">用户' + cursor.userId.slice(-4) + '</div>';
                document.body.appendChild(el);
                remoteCursors.set(cursor.userId, el);
            }
            el.style.left = cursor.x + 'px';
            el.style.top = cursor.y + 'px';
        }

        function removeRemoteCursor(userId) {
            const el = remoteCursors.get(userId);
            if (el) {
                el.remove();
                remoteCursors.delete(userId);
            }
        }

        document.addEventListener('keydown', (e) => {
            if ((e.ctrlKey || e.metaKey) && e.key === 'z' && myOperations.length > 0) {
                e.preventDefault();
                const opId = myOperations.pop();
                ws.send(JSON.stringify({
                    type: 'undo',
                    userId: userId,
                    opId: opId
                }));
                // 从本地操作列表中删除
                const index = operations.findIndex(o => o.opId === opId);
                if (index !== -1) {
                    operations.splice(index, 1);
                }
                redrawAll();
            }
        });

        document.getElementById('exportBtn').addEventListener('click', () => {
            const link = document.createElement('a');
            link.download = 'whiteboard-' + getRoomId() + '-' + Date.now() + '.png';
            link.href = canvas.toDataURL('image/png');
            link.click();
        });

        initWebSocket();
    </script>
</body>
</html>`
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(html))
}

func main() {
	http.HandleFunc("/", serveIndex)
	http.HandleFunc("/ws", handleWebSocket)
	fmt.Println("Server starting on :8080...")
	fmt.Println("Visit http://localhost:8080 to use the whiteboard")
	fmt.Println("Use URL hash to specify room: http://localhost:8080#myroom")
	http.ListenAndServe(":8080", nil)
}
