TITLE Password Manager (PasswordManager.asm)
; Features: Account creation, Strong password generation, Password strength checker, One-Time Security Setup

.386
INCLUDE Irvine32.inc


; ==================== DATA SECTION ====================
.data
    ; --- Constants & Headers ---
    MAX_ACCOUNTS = 50
    USERNAME_LEN = 20
    PASSWORD_LEN = 30

    menuTitle   BYTE "==============================",0dh,0ah,"   PASSWORD MANAGER   ",0dh,0ah,"==============================",0dh,0ah,0
    menuOptions BYTE "1. Create new account",0dh,0ah,"2. Show saved accounts",0dh,0ah,"3. Check password strength",0dh,0ah,"4. Exit",0dh,0ah,"==============================",0dh,0ah,"Enter your choice: ",0
    
    ; --- Storage Arrays ---
    usernames   BYTE MAX_ACCOUNTS * USERNAME_LEN DUP(0)
    passwords   BYTE MAX_ACCOUNTS * PASSWORD_LEN DUP(0)
    sites       BYTE MAX_ACCOUNTS * 30 DUP(0)
    accountCount DWORD 0
    
    ; --- Buffers ---
    inputUsername BYTE USERNAME_LEN DUP(0)
    inputPassword BYTE PASSWORD_LEN DUP(0)
    tempPassword  BYTE PASSWORD_LEN DUP(0)
    inputSite     BYTE 30 DUP(0)
    passwordLength DWORD 0
    
    ; --- Messages ---
    promptUsername BYTE "Enter username: ",0
    promptPassword BYTE "Enter password: ",0
    promptPassword2 BYTE "Re-enter password: ",0
    promptSite     BYTE "Enter site/app name: ",0
    successMsg     BYTE "Account created successfully!",0dh,0ah,0
    errorMsg       BYTE "Error: Invalid choice!",0dh,0ah,0
    noAccountsMsg  BYTE "No accounts saved yet.",0dh,0ah,0
    passwordsDontMatch BYTE "Passwords don't match! Try again.",0dh,0ah,0
    emptyInputMsg  BYTE "Error: Input cannot be empty!",0dh,0ah,0
    endMessage BYTE "Function has ended successfully!!",0dh,0ah,0

    ; Strength Messages
    strengthCriteria BYTE "Criteria: MEDIUM (8+ chars, Uppercase letters, Lowercase letters, Numbers, and Special characters), STRONG (14+ chars)",0dh,0ah,0
    weakPasswordMsg BYTE "Warning: Weak password!",0dh,0ah,0
    mediumPasswordMsg BYTE "Medium strength password.",0dh,0ah,0
    strongPasswordMsg BYTE "Strong password!",0ah,0
    
    ; Output Headers
    accountHeader BYTE "Site/App",9,9,"Username",9,9,"Password",0dh,0ah,"--------",9,9,"--------",9,9,"--------",0dh,0ah,0
    newline       BYTE 0dh,0ah,0
    
    ; --- Generator Data ---
    generatedPassword BYTE PASSWORD_LEN DUP(0)
    genPassPrompt BYTE 0dh,0ah,"Would you like a strong password generated? (Enter 'Y' to accept, enter any other key to reject): ",0
    genPassMsg    BYTE "Generated password: ",0
    uppercase     BYTE "ABCDEFGHIJKLMNOPQRSTUVWXYZ",0
    lowercase     BYTE "abcdefghijklmnopqrstuvwxyz",0
    digits        BYTE "0123456789",0
    specialChars  BYTE "!@#$%^&*",0
    useGeneratedMsg BYTE "Use this password? (Enter 'Y' to accept, enter any other key to reject): ",0
   

    ; --- Verification Data ---
    securityAnswerSet BYTE 0
    promptSetSecAns BYTE "Set security answer for vault access (One-time setup): ",0
    questionMsg     BYTE "Verification required: Enter your security answer: ",0
    accessDeniedMsg BYTE "Incorrect answer. Access denied.",0dh,0ah,0
    correctAnswer   BYTE 20 DUP(0)
    answerBuffer    BYTE 20 DUP(0)









; ==================== CODE SECTION ====================
.code
main PROC
    call Randomize
MainMenu: 
    call Clrscr
    mov edx, OFFSET menuTitle
    call WriteString
    mov edx, OFFSET menuOptions
    call WriteString
    call ReadChar
    call WriteChar
    call Crlf
    call Crlf
    
    ; Checking what the user wants to do
    cmp al, '1'
    je CreateAccount
    cmp al, '2'
    je ShowAccounts
    cmp al, '3'
    je CheckPasswordStrength
    cmp al, '4'
    je ExitProgram
    
    ; Triggers incase of an error in choosing
    mov edx, OFFSET errorMsg
    call WriteString
    call WaitMsg
    jmp MainMenu

    ; Choices from before getting triggered
CreateAccount:
    call CreateNewAccount
    jmp MainMenu
ShowAccounts:
    call DisplaySavedAccounts
    jmp MainMenu
CheckPasswordStrength:
    call CheckPasswordStrengthMenu
    jmp MainMenu
ExitProgram:
    call Clrscr
    mov edx, OFFSET endMessage
    call WriteString
    exit
main ENDP

; ==================== CREATE ACCOUNT ====================
CreateNewAccount PROC
    call Clrscr
    
    ; Check if security answer is already set
    cmp securityAnswerSet, 1
    je SkipSecSetup

    ; Set security answer (one-time)
    mov edx, OFFSET promptSetSecAns
    call WriteString
    mov edx, OFFSET correctAnswer
    mov ecx, SIZEOF correctAnswer
    call ReadString
    test eax, eax
    jz HandleEmpty
    
    ; Shows that the security answer was set
    mov securityAnswerSet, 1

SkipSecSetup:
    ; Get Site Name
    mov edx, OFFSET promptSite
    call WriteString
    mov edx, OFFSET inputSite
    mov ecx, SIZEOF inputSite
    call ReadString
    test eax, eax
    jz HandleEmpty

    ; Get Username
    mov edx, OFFSET promptUsername
    call WriteString
    mov edx, OFFSET inputUsername
    mov ecx, SIZEOF inputUsername
    call ReadString
    test eax, eax
    jz HandleEmpty
    
    ; Ask if user wants to generate a password
    mov edx, OFFSET genPassPrompt
    call WriteString
    call ReadChar
    call WriteChar
    call Crlf
    or al, 20h ; Force into lowercase to check for "Y" capital
    cmp al, 'y'
    je GeneratePass
    
    ; Manual password entry
    jmp ManualEntry

GeneratePass:
    ; Generate 14-char password
    call Crlf
    mov edx, OFFSET genPassMsg
    call WriteString
    
    mov ecx, 14
    mov edi, OFFSET generatedPassword
GenLoop:
    mov eax, 4
    call RandomRange
    cmp eax, 0
    je DoUp
    cmp eax, 1
    je DoLow
    cmp eax, 2
    je DoDig
    
    mov esi, OFFSET specialChars
    mov eax, 8
    call RandomRange
    jmp Store
DoUp:
    mov esi, OFFSET uppercase
    mov eax, 26
    call RandomRange
    jmp Store
DoLow:
    mov esi, OFFSET lowercase
    mov eax, 26
    call RandomRange
    jmp Store
DoDig:
    mov esi, OFFSET digits
    mov eax, 10
    call RandomRange
Store:
    mov al, [esi+eax]
    stosb
    loop GenLoop
    mov byte ptr [edi], 0
    
    ; Display generated password
    mov edx, OFFSET generatedPassword
    call WriteString
    call Crlf
    call Crlf
    
    ; Ask if they want to use it
    mov edx, OFFSET useGeneratedMsg
    call WriteString
    call ReadChar
    call WriteChar
    call Crlf
    or al, 20h
    cmp al, 'y'
    jne ManualEntry
    
    ; Copy generated password to input buffer
    mov esi, OFFSET generatedPassword
    mov edi, OFFSET inputPassword
    mov ecx, 14
    rep movsb
    mov passwordLength, 14
    jmp CheckStr

ManualEntry:
    call GetPasswordWithConfirmation
    jc EndCreate
    cmp passwordLength, 0
    je HandleEmpty

CheckStr:
    mov esi, OFFSET inputPassword
    call CheckPasswordStrengthProc
    cmp eax, 2
    jae SaveIt
    mov edx, OFFSET weakPasswordMsg
    call WriteString
    call Crlf
    
SaveIt:
    call SaveAccount
    mov edx, OFFSET successMsg
    call WriteString
    call WaitMsg
    ret

HandleEmpty:
    mov edx, OFFSET emptyInputMsg
    call WriteString
    call WaitMsg
EndCreate:
    ret
CreateNewAccount ENDP

; ==================== INPUT & CONFIRM PASSWORD ====================
GetPasswordWithConfirmation PROC

; Ask for and recive the passowrd
    mov edx, OFFSET promptPassword
    call WriteString
    mov edx, OFFSET inputPassword
    mov ecx, SIZEOF inputPassword
    call ReadPasswordMasked
    mov passwordLength, eax
    
 ; Ask for the user to renter the passowrd
    mov edx, OFFSET promptPassword2
    call WriteString
    mov edx, OFFSET tempPassword
    mov ecx, SIZEOF tempPassword
    call ReadPasswordMasked
    
; Check if password and password renter are the same
    cmp eax, passwordLength ; Check if they are the same length
    jne Mismatch
    mov esi, OFFSET inputPassword
    mov edi, OFFSET tempPassword
    mov ecx, eax
    repe cmpsb ; Check all bytes in esi and edi until it has checked all of them ( using ecx as a counter )
    jne Mismatch 
    clc
    ret


; Incase the password and password reenter dont match
Mismatch:
    mov edx, OFFSET passwordsDontMatch
    call WriteString
    call WaitMsg
    stc
    ret
GetPasswordWithConfirmation ENDP

; ==================== MASKED INPUT ====================
ReadPasswordMasked PROC
    mov edi, edx
    xor ebx, ebx
InLoop:
    call ReadChar ; Checks if you cliked enter
    cmp al, 13 
    je DoneRead 
    cmp al, 8 ; checks if you clicked backspace
    je IsBack 
    cmp ebx, ecx ; check if the buffer is full
    jae InLoop ; if full, reset the loop 
    stosb
    inc ebx
    mov al, '*'
    call WriteChar
    jmp InLoop
IsBack: ;Deletes previous character
    test ebx, ebx
    jz InLoop
    dec edi
    dec ebx
    mov byte ptr [edi], 0
    mov al, 8
    call WriteChar
    mov al, 32
    call WriteChar
    mov al, 8
    call WriteChar
    jmp InLoop
DoneRead: ; Ends the input portion
    call Crlf
    mov byte ptr [edi], 0
    mov eax, ebx
    ret
ReadPasswordMasked ENDP

; ==================== SAVE TO MEMORY ====================
SaveAccount PROC
    pushad ; save all general registers
    
    ; Stores the Sites
    mov eax, 30
    mul accountCount
    lea edi, [sites + eax]
    mov esi, OFFSET inputSite
    mov ecx, 30
    rep movsb
    
    ; Stores the Usernames
    mov eax, USERNAME_LEN
    mul accountCount
    lea edi, [usernames + eax]
    mov esi, OFFSET inputUsername
    mov ecx, USERNAME_LEN
    rep movsb
    
    ; Stores the passwords
    mov eax, PASSWORD_LEN
    mul accountCount
    lea edi, [passwords + eax]
    mov esi, OFFSET inputPassword
    mov ecx, passwordLength
    rep movsb
    

    mov ecx, PASSWORD_LEN 
    sub ecx, passwordLength ; checks how many bites are empty. If 0, ends 
    jbe DoneSave 
    mov al, 0 ; sets nonused bytes to 0
    rep stosb

DoneSave:
    inc accountCount ; keep count of how many accounts are created
    popad
    ret
SaveAccount ENDP

; ==================== VERIFICATION ====================
VerifyAccess PROC
; Runs when wanting to check accounts

    cmp securityAnswerSet, 0
    je NotSetYet

    ; Sends out a message to ask the user to input their security answer
    mov edx, OFFSET questionMsg
    call WriteString

    ; Takes the inputed reply from the user
    mov edx, OFFSET answerBuffer
    mov ecx, 20
    call ReadString
    

    mov esi, OFFSET answerBuffer
    mov edi, OFFSET correctAnswer
CheckLoop: ; Checks all bytes togther to see if the answer is correct or not
    mov al, [esi]
    cmp al, [edi] ; Compares two bytes
    jne wrngAns 
    test al, al
    jz GoodAns
    inc esi ; move pointer
    inc edi ; move pointer
    jmp CheckLoop

GoodAns: 
    mov eax, 1
    ret
wrngAns:
    xor eax, eax
    ret
    
NotSetYet:
    mov eax, 1
    ret
VerifyAccess ENDP

; ==================== DISPLAY ACCOUNTS ====================
DisplaySavedAccounts PROC
    call VerifyAccess ; Checks if the user knows the security answer
    test eax, eax
    jz AccessDenied
    
    call Clrscr
    mov edx, OFFSET accountHeader
    call WriteString
    
    cmp accountCount, 0 ; incase no previous accounts
    jne ShowLoop 
    mov edx, OFFSET noAccountsMsg
    call WriteString
    call WaitMsg
    ret

AccessDenied: ; if security answer was incorrect
    mov edx, OFFSET accessDeniedMsg
    call WriteString
    call WaitMsg
    ret
    
ShowLoop:
    xor ebx, ebx

DisplayNext:
    cmp ebx, accountCount ; IF all accounts were displayed, end loop
    jae EndDisp
    
    ; Display for Site
    mov eax, 30
    mul ebx
    lea edx, [sites + eax]
    call WriteString
    mov al, 9
    call WriteChar
    call WriteChar
    
    ; Display for username
    mov eax, USERNAME_LEN
    mul ebx
    lea edx, [usernames + eax]
    call WriteString
    mov al, 9
    call WriteChar
    call WriteChar
    
    ; Display for password
    mov eax, PASSWORD_LEN
    mul ebx
    lea edx, [passwords + eax]
    call WriteString
    call Crlf
    
    inc ebx ; increases account loop counter
    jmp DisplayNext
EndDisp:
    call WaitMsg
    ret
DisplaySavedAccounts ENDP




; ==================== STRENGTH CHECKER ====================
CheckPasswordStrengthMenu PROC
    call Clrscr
    mov edx, OFFSET strengthCriteria
    call WriteString
    call Crlf
    mov edx, OFFSET promptPassword
    call WriteString
    mov edx, OFFSET tempPassword
    mov ecx, SIZEOF tempPassword
    call ReadPasswordMasked
    
    mov esi, OFFSET tempPassword
    call CheckPasswordStrengthProc
    call Crlf
    
    cmp eax, 3
    je IsStr
    cmp eax, 2
    je IsMed
    ; If less than 2 then weak
    mov edx, OFFSET weakPasswordMsg
    jmp ShowStr
IsMed:
    mov edx, OFFSET mediumPasswordMsg
    jmp ShowStr
IsStr:
    mov edx, OFFSET strongPasswordMsg
ShowStr:
    call WriteString
    call WaitMsg
    ret
CheckPasswordStrengthMenu ENDP

; Check how strong the passowrd is
CheckPasswordStrengthProc PROC
    pushad ; Save all general use registers
    mov edx, esi
    call StrLen ; count the length of the password
    mov ecx, eax
    
    cmp ecx, 8 ; Check if less than 8 cahracters
    jb ResultWeak
    
    xor ebx, ebx
    mov edi, esi
ScanLoop:
    mov al, [edi] ; Load one character from the password
    test al, al ; If the current cahracter is Null, ends loop
    jz DoneScan
    
    cmp al, '0' ; If less than  0 jump into non Number handling
    jb NotDig
    cmp al, '9' ;  If more than 9 jump into non Number handling
    ja NotDig
    or bl, 4    ; Sets the bit in bl currospunding to that there is a Number in the password
    jmp NextCh
NotDig:
    cmp al, 'A' ; Checks if less than A, if so sends to check for lowercase letters
    jb NotUp
    cmp al, 'Z' ; Checks if more than Z, if so sends to check for lowercase letters
    ja NotUp
    or bl, 1    ; Sets the bit in bl currospunding to that there is an uppercase lettter in the password
    jmp NextCh
NotUp:
    cmp al, 'a' ; Checks if less than a, if so sends to the special cahracter case
    jb NotLow
    cmp al, 'z' ; Checks if more than z, if so sends to the special cahracter case
    ja NotLow
    or bl, 2 ; Sets the bit in bl currospunding to that there is a lowercase lettter in the password
    jmp NextCh
NotLow:
    or bl, 8 ; Sets the bit in bl currospunding to that there is a special character in the password
NextCh:
    inc edi ; Increaments and resets the loop
    jmp ScanLoop
DoneScan:
    cmp bl, 0Fh ; Checks the bl register to see if all conditions are met ( bl = 0Fh = 0000 1111b )
    jne ResultWeak ; if not, then the password is weak

    
    cmp ecx, 14 ; Check if length is 14 or more
    jae ResultStrong
    mov dword ptr [esp+28], 2 ;  ; Label the password with medium strengths
    jmp EndCheck
ResultStrong:
    mov dword ptr [esp+28], 3 ; Label the password with strong strengths
    jmp EndCheck
ResultWeak:
    mov dword ptr [esp+28], 1 ; Label the password with weak strengths
EndCheck: 
    popad ; Restores the saved passwords ( saved using pushad )
    ret
CheckPasswordStrengthProc ENDP

StrLen PROC
    push edi ; save edi
    mov edi, edx
    xor eax, eax
LenLoop:
    cmp byte ptr [edi], 0 ; If the current cahracter is Null, ends loop
    je DoneLen
    inc eax
    inc edi
    jmp LenLoop
DoneLen:
    pop edi ; restore edi
    ret
StrLen ENDP

END main
