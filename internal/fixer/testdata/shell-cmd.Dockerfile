FROM ubuntu:24.04
USER 1000
ENTRYPOINT ./entrypoint.sh
CMD java -Xmx512m -Dspring.profiles.active=$PROFILE -jar app.jar
