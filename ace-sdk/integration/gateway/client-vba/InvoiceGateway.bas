Attribute VB_Name = "InvoiceGateway"
Option Explicit

' Mint an encrypted invoice eNFT from the selected invoice row through an ACE invoice gateway.
'
' Workbook layout:
'   Invoice sheet (activate a data row, then press the assigned button):
'     A = Doc Number (required)        B = Legal ID (optional; defaults to Doc Number)
'     C = Currency (required, e.g. EUR) D = Face Amount in minor units (required, e.g. 100000 for 1000.00)
'     E = Financing Base in minor units (optional; blank defaults to Face Amount)
'     F = Due Date (optional Excel date; blank defaults to 30 days from issue)
'     G = Buyer Name (optional)        H = Description (optional)
'     I = Result (written by macro)    J = Mint transaction (written)
'     K = Token ID (written)           L = Content commitment (written)
'   Settings sheet:
'     B1 = Gateway URL, e.g. http://127.0.0.1:8787
'     B2 = Recipient contact card JSON (the wallet card object, as text; it must be a signed card)
'     B3 = Optional gateway token; prefer the ACE_GATEWAY_TOKEN environment variable instead
'
' The workbook holds no ACE-GF mnemonic or passphrase.
'
' Windows: Developer > Insert > Button (Form Control), then Assign Macro > MintSelectedInvoice.
' Mac: In Mac Excel there is no Form Control button. Use Insert > Shapes > Rounded Rectangle,
'      right-click the shape > Assign Macro > MintSelectedInvoice. Ignore Insert > Forms
'      (that opens Microsoft Forms). Import this module through Tools > Macro > Visual Basic
'      Editor > File > Import File, save as .xlsm, and run install-mac-helper.sh once before
'      using the macro on macOS (restart Excel afterwards).

Public Sub MintSelectedInvoice()
    On Error GoTo Fail

    Dim ws As Worksheet
    Set ws = ActiveSheet
    If StrComp(ws.Name, "Settings", vbTextCompare) = 0 Then
        Err.Raise vbObjectError + 1, , "Select an invoice row on the Invoice sheet first."
    End If

    Dim r As Long
    r = ActiveCell.Row
    If r <= 1 Then
        Err.Raise vbObjectError + 2, , "Select a data row below the header row."
    End If

    Dim docNumber As String
    Dim legalId As String
    Dim currencyCode As String
    Dim faceAmount As String
    Dim financingBase As String
    Dim buyerName As String
    Dim description As String
    docNumber = TextCell(ws, r, 1)
    legalId = TextCell(ws, r, 2)
    currencyCode = TextCell(ws, r, 3)
    faceAmount = AmountCell(ws, r, 4)
    financingBase = AmountCell(ws, r, 5)
    buyerName = TextCell(ws, r, 7)
    description = TextCell(ws, r, 8)

    If docNumber = "" Then Err.Raise vbObjectError + 3, , "Column A (Doc Number) is required."
    If currencyCode = "" Then Err.Raise vbObjectError + 4, , "Column C (Currency) is required."
    If faceAmount = "" Then Err.Raise vbObjectError + 5, , "Column D (Face Amount) is required."

    Dim settings As Worksheet
    On Error Resume Next
    Set settings = ThisWorkbook.Worksheets("Settings")
    On Error GoTo Fail
    If settings Is Nothing Then Err.Raise vbObjectError + 6, , "Add a sheet named Settings (B1 URL, B2 recipient card JSON)."

    Dim gatewayUrl As String
    gatewayUrl = Trim$(CStr(settings.Range("B1").Value))
    If gatewayUrl = "" Then Err.Raise vbObjectError + 7, , "Settings!B1 must contain the gateway URL."
    Do While Right$(gatewayUrl, 1) = "/"
        gatewayUrl = Left$(gatewayUrl, Len(gatewayUrl) - 1)
    Loop

    Dim cardJson As String
    cardJson = Trim$(CStr(settings.Range("B2").Value))
    If Len(cardJson) < 2 Or Left$(cardJson, 1) <> "{" Or Right$(cardJson, 1) <> "}" Then
        Err.Raise vbObjectError + 8, , "Settings!B2 must contain the recipient contact card JSON object."
    End If

    Dim token As String
    token = Trim$(Environ$("ACE_GATEWAY_TOKEN"))
    If token = "" Then token = Trim$(CStr(settings.Range("B3").Value))

    Dim dueUnix As Long
    dueUnix = 0
    If Not IsEmpty(ws.Cells(r, 6).Value) And Not IsError(ws.Cells(r, 6).Value) Then
        If IsDate(ws.Cells(r, 6).Value) Then dueUnix = DateDiff("s", #1/1/1970#, CDate(ws.Cells(r, 6).Value))
    End If

    Dim invoiceJson As String
    invoiceJson = """docNumber"":" & JsonString(docNumber)
    If legalId <> "" Then invoiceJson = invoiceJson & ",""legalId"":" & JsonString(legalId)
    invoiceJson = invoiceJson & ",""currency"":" & JsonString(currencyCode)
    invoiceJson = invoiceJson & ",""faceAmount"":" & JsonString(faceAmount)
    If financingBase <> "" Then invoiceJson = invoiceJson & ",""financingBase"":" & JsonString(financingBase)
    If dueUnix > 0 Then invoiceJson = invoiceJson & ",""dueAt"":" & CStr(dueUnix)
    If buyerName <> "" Then invoiceJson = invoiceJson & ",""buyerName"":" & JsonString(buyerName)
    If description <> "" Then invoiceJson = invoiceJson & ",""description"":" & JsonString(description)
    invoiceJson = invoiceJson & ",""source"":{" & _
        """application"":""excel"",""workbook"":" & JsonString(ThisWorkbook.Name) & _
        ",""sheet"":" & JsonString(ws.Name) & ",""row"":" & CStr(r) & "}"

    Dim requestId As String
    requestId = "excel-" & legalId & "-" & docNumber
    If legalId = "" Then requestId = "excel-" & docNumber
    If Len(requestId) > 128 Then requestId = Left$(requestId, 128)

    Dim body As String
    body = "{""requestId"":" & JsonString(requestId) & _
        ",""invoice"":{" & invoiceJson & "}" & _
        ",""recipient"":{""card"":" & cardJson & "}}"

    ws.Cells(r, 9).Value = "Minting..."
    ws.Cells(r, 10).Value = ""
    ws.Cells(r, 11).Value = ""
    DoEvents

    Dim status As Long
    Dim response As String
    PostJson gatewayUrl & "/v1/invoices/mint", body, token, response, status
    If status < 200 Or status >= 300 Then
        Dim errorMessage As String
        errorMessage = JsonField(response, "message")
        If errorMessage = "" Then errorMessage = Left$(response, 300)
        ws.Cells(r, 9).Value = "Error " & CStr(status)
        Err.Raise vbObjectError + 9, , "Gateway returned HTTP " & CStr(status) & ": " & errorMessage
    End If

    Dim mintTx As String
    Dim tokenId As String
    Dim commitment As String
    mintTx = JsonField(response, "mintTx")
    tokenId = JsonField(response, "tokenId")
    commitment = JsonField(response, "contentCommitment")
    ws.Cells(r, 9).Value = "Minted"
    ws.Cells(r, 10).Value = mintTx
    ws.Cells(r, 11).Value = tokenId
    If commitment <> "" Then ws.Cells(r, 12).Value = commitment
    MsgBox "Invoice minted." & vbCrLf & "Transaction: " & mintTx, vbInformation, "ACE invoice gateway"
    Exit Sub

Fail:
    MsgBox "Invoice mint failed: " & Err.Description, vbExclamation, "ACE invoice gateway"
End Sub

Private Function TextCell(ws As Worksheet, r As Long, c As Long) As String
    Dim v As Variant
    v = ws.Cells(r, c).Value
    If IsEmpty(v) Or IsError(v) Then
        TextCell = ""
    Else
        TextCell = Trim$(CStr(v))
    End If
End Function

Private Function AmountCell(ws As Worksheet, r As Long, c As Long) As String
    Dim v As Variant
    v = ws.Cells(r, c).Value
    If IsEmpty(v) Or IsError(v) Then
        AmountCell = ""
    ElseIf VarType(v) <> vbString And IsNumeric(v) Then
        AmountCell = Format$(v, "0")
    Else
        AmountCell = Trim$(CStr(v))
    End If
End Function

Private Function JsonString(value As String) As String
    Dim q As String
    q = Chr$(34)
    Dim i As Long
    Dim ch As String
    Dim code As Long
    Dim result As String
    result = q
    For i = 1 To Len(value)
        ch = Mid$(value, i, 1)
        code = AscW(ch) And &HFFFF&
        Select Case code
        Case 34
            result = result & "\" & q
        Case 92
            result = result & "\\"
        Case 8
            result = result & "\b"
        Case 9
            result = result & "\t"
        Case 10
            result = result & "\n"
        Case 12
            result = result & "\f"
        Case 13
            result = result & "\r"
        Case 0 To 31
            result = result & "\u" & Right$("0000" & Hex$(code), 4)
        Case Else
            result = result & ch
        End Select
    Next i
    JsonString = result & q
End Function

' Minimal string-field reader for the gateway's small JSON responses.
Private Function JsonField(json As String, fieldName As String) As String
    Dim q As String
    q = Chr$(34)
    Dim marker As String
    marker = q & fieldName & q & ":"
    Dim startPos As Long
    startPos = InStr(1, json, marker, vbBinaryCompare)
    If startPos = 0 Then
        JsonField = ""
        Exit Function
    End If
    startPos = startPos + Len(marker)
    If Mid$(json, startPos, 1) = q Then startPos = startPos + 1
    Dim i As Long
    Dim ch As String
    Dim out As String
    Dim escaped As Boolean
    For i = startPos To Len(json)
        ch = Mid$(json, i, 1)
        If escaped Then
            out = out & ch
            escaped = False
        ElseIf ch = "\" Then
            escaped = True
        ElseIf ch = q Then
            Exit For
        Else
            out = out & ch
        End If
    Next i
    JsonField = out
End Function

' Sends the JSON request with WinHTTP on Windows, or with curl through the
' bundled AppleScript helper on macOS (install it once with install-mac-helper.sh).
Private Sub PostJson(url As String, body As String, token As String, ByRef responseText As String, ByRef statusCode As Long)
#If Mac Then
    Dim arg As String
    arg = url & Chr$(31) & token & Chr$(31) & body
    Dim result As String
    result = AppleScriptTask("ace_gateway.scpt", "aceGatewayPost", arg)
    Const statusMarker As String = "|__ACE_HTTP_STATUS__|"
    Dim splitPos As Long
    splitPos = InStrRev(result, statusMarker)
    If splitPos = 0 Then
        Err.Raise vbObjectError + 10, , "Mac gateway helper returned an unexpected response. Run install-mac-helper.sh once, restart Excel, and try again. " & Left$(result, 200)
    End If
    responseText = Left$(result, splitPos - 1)
    Dim statusText As String
    statusText = Trim$(Mid$(result, splitPos + Len(statusMarker)))
    If Not IsNumeric(statusText) Then
        Err.Raise vbObjectError + 11, , "Mac gateway helper failed: " & Left$(result, 300)
    End If
    statusCode = CLng(statusText)
#Else
    Dim http As Object
    Set http = CreateObject("WinHttp.WinHttpRequest.5.1")
    http.SetTimeouts 5000, 5000, 60000, 60000
    http.Open "POST", url, False
    http.SetRequestHeader "Content-Type", "application/json"
    If token <> "" Then http.SetRequestHeader "Authorization", "Bearer " & token
    http.Send body
    statusCode = http.Status
    responseText = http.ResponseText
#End If
End Sub
