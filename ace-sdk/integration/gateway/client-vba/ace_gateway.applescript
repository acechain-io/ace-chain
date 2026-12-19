on aceGatewayPost(arg)
	set oldDelims to AppleScript's text item delimiters
	set AppleScript's text item delimiters to (ASCII character 31)
	set parts to text items of arg
	set AppleScript's text item delimiters to oldDelims
	if (count of parts) < 3 then error "bad argument count"
	set endpointUrl to item 1 of parts
	set tokenText to item 2 of parts
	set requestBody to item 3 of parts
	set cmd to "/usr/bin/curl -sS --max-time 120 -X POST -H " & quoted form of "Content-Type: application/json" & " -w " & quoted form of ("|__ACE_HTTP_STATUS__|%{http_code}")
	if tokenText is not "" then
		set cmd to cmd & " -H " & quoted form of ("Authorization: Bearer " & tokenText)
	end if
	set cmd to cmd & " --data-binary " & quoted form of requestBody & " " & quoted form of endpointUrl
	try
		return do shell script cmd
	on error errMsg number errNum
		return "ERROR " & errNum & ": " & errMsg
	end try
end aceGatewayPost
