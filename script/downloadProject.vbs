Option Explicit

Dim fso, shell, configFile, line, parts
Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")

' Open the configuration file for reading
Set configFile = fso.OpenTextFile("config.txt", 1)

' Loop through each line in the file
Do Until configFile.AtEndOfStream
    line = configFile.ReadLine

    ' Split the line into URL and branch
    parts = Split(line, ",")

    ' Execute git clone command with specific branch
    shell.Run "cmd /c git clone -b " & parts(1) & " " & parts(0)
Loop

configFile.Close