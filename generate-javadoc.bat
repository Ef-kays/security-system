@echo off
echo Generating Javadocs for Security System Module...
mvn compile javadoc:javadoc
echo Javadocs generated successfully under docs\apidocs\index.html
pause
