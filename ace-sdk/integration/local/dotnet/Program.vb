Imports System
Imports System.Collections.Generic
Imports System.IO
Imports System.Threading.Tasks

Module Program
    Sub Main(args As String())
        RunAsync().GetAwaiter().GetResult()
    End Sub

    Private Async Function RunAsync() As Task
        Try
            Dim rpcUrl = Required("RPC_URL")
            Dim chainId = UInteger.Parse(Required("CHAIN_ID"))
            Dim recipientPath = Required("RECIPIENT_JSON_FILE")
            Dim mnemonic = If(Environment.GetEnvironmentVariable("ACEGF_MNEMONIC"), "").Trim()
            Dim passphrase = If(Environment.GetEnvironmentVariable("ACEGF_PASSPHRASE"), "")
            Dim envFile = Environment.GetEnvironmentVariable("ACEGF_ENV_FILE")
            If Not String.IsNullOrWhiteSpace(envFile) Then
                LoadIdentityFromEnvFile(envFile.Trim(), mnemonic, passphrase)
            End If
            Dim words = mnemonic.Split(New Char() {" "c, ChrW(9), ChrW(10), ChrW(11), ChrW(12), ChrW(13)}, StringSplitOptions.RemoveEmptyEntries)
            If words.Length < 12 Then
                Throw New InvalidOperationException("ACEGF_MNEMONIC is missing or too short (set it, or point ACEGF_ENV_FILE at an .acegf.env file)")
            End If
            Dim recipient = RecipientKeys.LoadFromFile(recipientPath)

            Dim now = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
            Dim runId = "VB-" & DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()
            Dim invoice As New InvoiceInput With {
                .DocNumber = EnvOr("INVOICE_DOC_NUMBER", "INV-" & runId),
                .LegalId = EnvOr("INVOICE_LEGAL_ID", "VAT-" & runId),
                .Currency = EnvOr("INVOICE_CURRENCY", "EUR"),
                .FaceAmount = EnvOr("INVOICE_FACE_AMOUNT", "100000"),
                .FinancingBase = EnvOr("INVOICE_FINANCING_BASE", "80000"),
                .IssuedAt = now,
                .DueAt = now + 30L * 86400L,
                .SellerName = EnvOr("SELLER_NAME", "Demo Seller"),
                .BuyerName = EnvOr("BUYER_NAME", "Demo Buyer"),
                .Description = "Invoice minted from the local VB.NET integration sample",
                .LineItems = New List(Of InvoiceLineItem) From {
                    New InvoiceLineItem With {
                        .Description = "Consulting services",
                        .Quantity = "1",
                        .UnitPrice = "100000",
                        .Amount = "100000"
                    }
                },
                .Source = New InvoiceSource With {
                    .Application = "vbnet",
                    .Sheet = "Invoice",
                    .Row = 2L
                }
            }
            Dim registerGraphDocument = EnvOr("REGISTER_GRAPH_DOCUMENT", "1") <> "0"

            Dim minter = Await AceLocalInvoiceMinter.OpenAsync(rpcUrl, chainId, mnemonic, passphrase)
            Dim result = Await minter.MintInvoiceAsync(invoice, recipient, registerGraphDocument)
            Console.WriteLine("issuer id_com:  " & result.IssuerIdCom)
            Console.WriteLine("recipient:      " & result.RecipientIdCom)
            Console.WriteLine("collection id:  " & result.CollectionId)
            Console.WriteLine("token id:       " & result.TokenId)
            Console.WriteLine("mint tx:        " & result.MintTx & " (block " & result.BlockSlot.ToString() & ")")
            Console.WriteLine("commitment:     " & result.ContentCommitment)
            Console.WriteLine("uri:            " & result.Uri)
            Console.WriteLine("envelope bytes: " & result.EnvelopeBytes.ToString())
            If result.GraphDocumentId <> "" Then
                Console.WriteLine("graph doc id:   " & result.GraphDocumentId)
                Console.WriteLine("graph tx:       " & result.GraphTx & " (block " & result.GraphBlockSlot.ToString() & ")")
            End If
        Catch ex As Exception
            Console.Error.WriteLine(ex.Message)
            Environment.ExitCode = 1
        End Try
    End Function

    Private Shared Sub LoadIdentityFromEnvFile(path As String, ByRef mnemonic As String, ByRef passphrase As String)
        If Not File.Exists(path) Then Throw New FileNotFoundException("ACEGF_ENV_FILE does not exist", path)
        If Not OperatingSystem.IsWindows() Then
            Dim mode = File.GetUnixFileMode(path)
            If (CInt(mode) And &H3F) <> 0 Then
                Throw New InvalidOperationException(path & " is accessible to group or others; run chmod 600 on it")
            End If
        End If
        For Each line In File.ReadAllLines(path)
            Dim trimmed = line.Trim()
            If trimmed = "" OrElse trimmed.StartsWith("#", StringComparison.Ordinal) OrElse Not trimmed.Contains("="c) Then Continue For
            Dim index = trimmed.IndexOf("="c)
            Dim key = trimmed.Substring(0, index)
            Dim value = trimmed.Substring(index + 1)
            If value.Length >= 2 Then
                Dim first = value.Chars(0)
                Dim last = value.Chars(value.Length - 1)
                If (first = """"c AndAlso last = """"c) OrElse (first = "'"c AndAlso last = "'"c) Then
                    value = value.Substring(1, value.Length - 2)
                End If
            End If
            If key = "ACEGF_MNEMONIC" Then
                mnemonic = value.Trim()
            ElseIf key = "ACEGF_PASSPHRASE" Then
                passphrase = value
            End If
        Next
    End Sub

    Private Shared Function EnvOr(name As String, fallback As String) As String
        Dim value = Environment.GetEnvironmentVariable(name)
        If String.IsNullOrWhiteSpace(value) Then Return fallback
        Return value.Trim()
    End Function

    Private Shared Function Required(name As String) As String
        Dim value = Environment.GetEnvironmentVariable(name)
        If String.IsNullOrWhiteSpace(value) Then Throw New InvalidOperationException("set " & name)
        Return value.Trim()
    End Function
End Module
