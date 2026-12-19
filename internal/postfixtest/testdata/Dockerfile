# Postfix 3.7 of Debian 12, in front of a post office (postfix_test.go).
FROM debian:bookworm
RUN echo "postfix postfix/main_mailer_type select No configuration" | debconf-set-selections && \
    apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq postfix swaks procps netcat-openbsd >/dev/null && \
    rm -rf /var/lib/apt/lists/*
