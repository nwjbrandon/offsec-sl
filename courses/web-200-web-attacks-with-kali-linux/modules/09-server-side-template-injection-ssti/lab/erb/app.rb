# Greeting Card Studio (Ruby/ERB edition) - intentionally VULNERABLE lab app
# (WEB-200 Module 09). Contrast service for the Jinja2 app.
#
# The /greet endpoint concatenates the user-supplied 'name' INTO an ERB
# template string and evaluates it, which is the Ruby flavour of Server-Side
# Template Injection. Any <%= ... %> in 'name' runs as Ruby on the server.
#
# Pure standard library only (socket + erb + cgi) so the image needs no gems.
# Do NOT deploy this. Bind to localhost only. See lab/README.md.

require "socket"
require "erb"
require "cgi"

# A Ruby constant the app defines. SSTI can read it directly with
# <%= LAB_SECRET %> - the ERB analogue of leaking Flask's config. (Lab marker.)
LAB_SECRET = "ERB-LAB{ruby_c0nstant_l3aked}".freeze

PORT = 8080

def render_greet(name)
  # VULNERABLE: 'name' is concatenated into the ERB source before it is
  # evaluated. The SAFE version keeps the template constant and passes data in,
  # e.g.  ERB.new("<h2>Hello <%= name %></h2>").result(binding)
  src = "<h2>Hello " + name + ", enjoy your card!</h2>"
  ERB.new(src).result(binding)
end

def index_page
  <<~HTML
    <!doctype html>
    <html>
    <head><title>Greeting Card Studio (Ruby/ERB)</title></head>
    <body>
      <h1>Greeting Card Studio (Ruby/ERB)</h1>
      <p>Pass your name to <code>/greet?name=</code>.</p>
      <ul>
        <li><a href="/greet?name=Alex">Greet Alex</a></li>
        <li><a href="/greet?name=Priya">Greet Priya</a></li>
      </ul>
    </body>
    </html>
  HTML
end

def http_response(body, status = "200 OK")
  "HTTP/1.1 #{status}\r\n" \
  "Content-Type: text/html; charset=utf-8\r\n" \
  "Content-Length: #{body.bytesize}\r\n" \
  "Connection: close\r\n\r\n#{body}"
end

server = TCPServer.new("0.0.0.0", PORT)
warn "ERB lab listening on 0.0.0.0:#{PORT} (lab only - localhost)"

loop do
  client = server.accept
  begin
    request_line = client.gets
    next if request_line.nil?

    # Drain remaining headers.
    while (line = client.gets) && line != "\r\n"
    end

    _method, path, _proto = request_line.split(" ", 3)
    route, query = path.to_s.split("?", 2)

    body =
      if route == "/greet"
        params = CGI.parse(query.to_s)
        name = (params["name"] && params["name"].first) || "guest"
        begin
          render_greet(name)
        rescue => e
          # Leak the engine/exception on error - a realistic SSTI signal.
          "<pre>ERB error: #{CGI.escapeHTML(e.class.to_s)}: " \
          "#{CGI.escapeHTML(e.message)}</pre>"
        end
      else
        index_page
      end

    client.write(http_response(body))
  rescue => e
    warn "request error: #{e.class}: #{e.message}"
  ensure
    client.close
  end
end
