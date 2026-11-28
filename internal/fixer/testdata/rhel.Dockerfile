FROM rockylinux:9
RUN dnf install -y httpd-tools \
 && echo done
CMD ["/bin/bash"]
