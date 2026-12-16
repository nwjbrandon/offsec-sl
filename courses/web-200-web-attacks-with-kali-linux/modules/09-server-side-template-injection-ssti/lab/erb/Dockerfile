# Pinned base image for reproducibility. ERB, socket and cgi are stdlib, so no
# gems are needed.
FROM ruby:3.3.5-alpine3.20

WORKDIR /app
COPY app.rb /app/app.rb

# Plant the flag file that command execution must read.
RUN printf 'ERB-LAB{rce_via_ruby_backticks}\n' > /flag.txt

EXPOSE 8080
CMD ["ruby", "app.rb"]
