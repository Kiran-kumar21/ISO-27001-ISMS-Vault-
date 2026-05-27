import http.server
import socketserver
import webbrowser
import os

import json

PORT = 8000
DIRECTORY = os.path.dirname(os.path.abspath(__file__))
CUSTOM_RISKS_FILE = os.path.join(DIRECTORY, 'custom_risks.json')

class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=DIRECTORY, **kwargs)

    def do_POST(self):
        if self.path == '/save_risk':
            content_length = int(self.headers['Content-Length'])
            post_data = self.rfile.read(content_length)
            
            try:
                new_risk = json.loads(post_data.decode('utf-8'))
                
                # Load existing data or initialize empty list
                if os.path.exists(CUSTOM_RISKS_FILE):
                    with open(CUSTOM_RISKS_FILE, 'r') as f:
                        data = json.load(f)
                else:
                    data = []
                
                # Append and save
                data.append(new_risk)
                with open(CUSTOM_RISKS_FILE, 'w') as f:
                    json.dump(data, f, indent=4)
                
                self.send_response(200)
                self.send_header('Content-type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({"status": "success", "message": "Risk saved successfully"}).encode('utf-8'))
            except Exception as e:
                self.send_response(500)
                self.send_header('Content-type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({"status": "error", "message": str(e)}).encode('utf-8'))
        else:
            self.send_response(404)
            self.end_headers()

def start_server():
    port = PORT
    httpd = None
    
    # Try to start the server on PORT, if busy, let OS find an available port
    while port < PORT + 10:
        try:
            socketserver.TCPServer.allow_reuse_address = True
            httpd = socketserver.TCPServer(("", port), Handler)
            break
        except OSError:
            port += 1
            
    if not httpd:
        print("Could not find an available port.")
        return

    print(f"Serving at http://localhost:{port}")
    print("Press Ctrl+C to stop.")
    webbrowser.open(f"http://localhost:{port}/index.html")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        httpd.server_close()

if __name__ == "__main__":
    start_server()
