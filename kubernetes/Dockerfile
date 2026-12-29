# The program from build.sh in an image without a shell. Build it from the root of the repository:
#   ./build.sh && docker build -f kubernetes/Dockerfile -t bloodgate .
# Run build.sh on Debian 12, like the releases. A program from a newer Linux needs a newer glibc than this image has, and does not start.
FROM gcr.io/distroless/base-nossl-debian12:nonroot
COPY build/bloodgate /usr/bin/bloodgate
ENTRYPOINT ["/usr/bin/bloodgate"]
