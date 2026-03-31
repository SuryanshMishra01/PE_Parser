#include<iostream>
#include<fstream>
#include<Windows.h>
#include<vector>
#include<string>
#include <windows.h>
#include <shobjidl.h>



using namespace std;

void static openPEFile(vector<char>& vecPE, const char* filePath) {

	ifstream ifile(filePath,ios_base::binary);
	if (!ifile) {
		cout << "File was not opened !!" << endl;
		return;
	}
	cout << "File opened successfully !!"<<endl;
	ifile.seekg(0, ios::end);
	size_t size = ifile.tellg();
	vecPE.resize(size);
	ifile.seekg(ios::beg);
	ifile.read(vecPE.data(), size);
	ifile.close();


}



static IMAGE_SECTION_HEADER* findSectionHeaderByRVA(vector<char>& vecPE, DWORD RVA,int peOffset, IMAGE_NT_HEADERS* imgNTHdr){
	int NTHdrOffset = 4 + 20 + imgNTHdr->FileHeader.SizeOfOptionalHeader;

	int sectionsHdrOffset = peOffset + NTHdrOffset;

	int totalSections = imgNTHdr->FileHeader.NumberOfSections;
	// Looping through each sections 
	for (int i = 0;i < totalSections;i++) {
		IMAGE_SECTION_HEADER* imgSectnHdr = (IMAGE_SECTION_HEADER*)(vecPE.data() +
			sectionsHdrOffset + i * sizeof(IMAGE_SECTION_HEADER));
		if (RVA >= imgSectnHdr->VirtualAddress && RVA < imgSectnHdr->VirtualAddress +
			max(imgSectnHdr->Misc.VirtualSize, imgSectnHdr->SizeOfRawData)) {
			return imgSectnHdr;
		}
	}
	return nullptr;
	 
}


// this functn prints the imported DLL functions from the import descriptor
static void printImportDLLFunctions(IMAGE_IMPORT_DESCRIPTOR* importDesc, vector<char>& vecPE, int peOffset, IMAGE_NT_HEADERS* imgNTHdr) {
	
	IMAGE_SECTION_HEADER* imgSectnHdrofList = findSectionHeaderByRVA(vecPE, importDesc->OriginalFirstThunk, peOffset, imgNTHdr);
	int DLLFuncListOffset{};


	if (imgSectnHdrofList != nullptr) {
		DLLFuncListOffset = imgSectnHdrofList->PointerToRawData + (importDesc->OriginalFirstThunk
			- imgSectnHdrofList ->VirtualAddress);
	}
	IMAGE_THUNK_DATA* DLLFunctnThunk = (IMAGE_THUNK_DATA*)(vecPE.data() + DLLFuncListOffset);

	int totalFunc = 0;
	int ordinalFunc = 0;
	while (DLLFunctnThunk->u1.AddressOfData != 0) {

		if (DLLFunctnThunk->u1.Ordinal & IMAGE_ORDINAL_FLAG32) {
			ordinalFunc++;
		}
		else {
			int DLLFuncOffset{};
			
			IMAGE_SECTION_HEADER* imgSectnHdrofFuncName = (IMAGE_SECTION_HEADER*)findSectionHeaderByRVA(vecPE, (DWORD)DLLFunctnThunk ->u1.AddressOfData, peOffset, imgNTHdr);
			
			if (imgSectnHdrofFuncName != nullptr) {
				DLLFuncOffset = imgSectnHdrofFuncName->PointerToRawData + (DLLFunctnThunk->u1.AddressOfData
					- imgSectnHdrofFuncName ->VirtualAddress);
			}
			IMAGE_IMPORT_BY_NAME* DLLFuncByName  = (IMAGE_IMPORT_BY_NAME *)(vecPE.data() + DLLFuncOffset);
			string DLLFuncName(DLLFuncByName->Name);
			cout << DLLFuncName << endl;



		}
			 

		totalFunc++;
		DLLFunctnThunk++;

	}
	cout << "Total functions imported: " << totalFunc << endl;
	cout << "Total functions imported by ordinal: " << ordinalFunc << endl;
	
}


// this functn prints DLL name from the import descriptor
static void printImportDLLName(IMAGE_IMPORT_DESCRIPTOR* importDesc, vector<char>& vecPE, int peOffset, IMAGE_NT_HEADERS* imgNTHdr) {
	IMAGE_SECTION_HEADER* imgSectnHdr = findSectionHeaderByRVA(vecPE, importDesc->Name, peOffset, imgNTHdr);
	int DLLNameOffset{};

	if (imgSectnHdr != nullptr) {
		DLLNameOffset = imgSectnHdr->PointerToRawData + (importDesc->Name
			- imgSectnHdr->VirtualAddress);
	}
	const char* DLLName = (const char*)(vecPE.data() + DLLNameOffset);
	cout << "\nThe DLL Import: " << DLLName << endl;
	

}

// function to print section names
static void printSectionNames(vector<char>& vecPE, int peOffset, IMAGE_NT_HEADERS* imgNTHdr) {
	int NtHeadeOffset = 4 + 20 + imgNTHdr->FileHeader.SizeOfOptionalHeader;
	int sectionsHdrOffset = peOffset + NtHeadeOffset;

	for(int i =0; i < imgNTHdr->FileHeader.NumberOfSections; i++) {
		IMAGE_SECTION_HEADER* imgSectnHdr = (IMAGE_SECTION_HEADER*)(vecPE.data() + sectionsHdrOffset + i * sizeof(IMAGE_SECTION_HEADER));
		cout << "Section Name: " << imgSectnHdr->Name << endl;
		cout << "Virtual Address: 0x" << hex << imgSectnHdr->VirtualAddress << dec << endl;
		cout << "Size of Raw Data: " << imgSectnHdr->SizeOfRawData << endl;
		cout << "Pointer to Raw Data: 0x" << hex << imgSectnHdr->PointerToRawData << dec << endl;
		cout << "----------------------------------------" << endl;
	}
}


void static parsePE(vector<char>& vecPE) {

	IMAGE_DOS_HEADER* dosHdr = (IMAGE_DOS_HEADER* )vecPE.data();
	if (dosHdr->e_magic != 0x5A4D) {
		cout << "File is not an executable !! " << hex<<dosHdr->e_magic<<endl;
		
	}
	else cout << "Its an executable with magic number: " <<hex<< dosHdr->e_magic <<dec<< endl;
	cout << "DOS Header (first 64 bytes):" << endl;
	for (int i = 0; i < 64; ++i) {
		printf("%02X ", static_cast<unsigned char>(vecPE[i]));
		if ((i + 1) % 16 == 0) cout << endl;

	}
	int  peOffset = dosHdr->e_lfanew;
	IMAGE_NT_HEADERS * imgNTHdr = (IMAGE_NT_HEADERS* )(vecPE.data() + peOffset);
	
	if (imgNTHdr->Signature != IMAGE_NT_SIGNATURE) {
		cout << "It is not a PE format file, PE Sign not found "<<hex<< imgNTHdr->Signature<<dec<<endl;
		return;
	}
	cout << "PE Sign is verified !!" << endl;

	/*IMAGE_FILE_HEADER* imgFileHdr = (IMAGE_FILE_HEADER* )(vecPE.data() + dosHdr->e_lfanew + 4);
	IMAGE_OPTIONAL_HEADER* img_OPHdr = (IMAGE_OPTIONAL_HEADER*)(vecPE.data() + dosHdr->e_lfanew + 24);*/
	cout << "\n -----------------File Header -------------------\n";
	cout << "Machine used: 0x" << hex << imgNTHdr->FileHeader.Machine << dec<<endl;
	cout << "No. of Sections (Section Headers): " << imgNTHdr->FileHeader.NumberOfSections<<endl;
	cout << "--------------------------------Info Of Sections----------------------------------\n";
	printSectionNames(vecPE, peOffset, imgNTHdr);

	cout << "Type of File: " << imgNTHdr->FileHeader.Characteristics << endl;
	cout << "---------------------Optional Header-------------------\n";
	cout << "Architecture used: ";
	
	if (imgNTHdr->OptionalHeader.Magic == 0x10b) cout << "32-Bit \n";
	else if (imgNTHdr->OptionalHeader.Magic == 0x20b) cout << "64-Bit \n";
	else cout << "Some other architecture not 32 or 64 Bit \n";
	
	
	IMAGE_DATA_DIRECTORY* ImgDataDirectory = imgNTHdr->OptionalHeader.DataDirectory;

	// finding the file offset of import table 
	int importTableFileOffset{};
	IMAGE_SECTION_HEADER*  impSectionHdr =  findSectionHeaderByRVA(vecPE, ImgDataDirectory[1].VirtualAddress, peOffset, imgNTHdr);
	
	if (impSectionHdr != nullptr) {
		importTableFileOffset = impSectionHdr->PointerToRawData + (ImgDataDirectory[1].VirtualAddress
			- impSectionHdr->VirtualAddress);
	}
	else {
		cout << "Import Section Header returned nullptr" << endl;
	}


	cout << "---------------------------Imported DLLs and Functions--------------------------"<<endl;
	IMAGE_IMPORT_DESCRIPTOR* importDesc = (IMAGE_IMPORT_DESCRIPTOR *) (vecPE.data() + importTableFileOffset);
	while (importDesc->Name != 0) {
		printImportDLLName(importDesc, vecPE, peOffset, imgNTHdr);
		printImportDLLFunctions(importDesc, vecPE, peOffset, imgNTHdr);
		importDesc++;

	}
}


// File Explorer select a file function



const char* OpenFileAndGetPath()
{
	static char result[MAX_PATH] = { 0 };   // static = safe after return
	result[0] = '\0';

	HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
	if (FAILED(hr))
		return "";

	IFileDialog* fileDialog = nullptr;

	hr = CoCreateInstance(
		CLSID_FileOpenDialog,
		nullptr,
		CLSCTX_INPROC_SERVER,
		IID_PPV_ARGS(&fileDialog)
	);

	if (SUCCEEDED(hr)) {
		hr = fileDialog->Show(nullptr);
		if (SUCCEEDED(hr)) {
			IShellItem* item = nullptr;
			if (SUCCEEDED(fileDialog->GetResult(&item))) {
				PWSTR widePath = nullptr;
				if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &widePath))) {

					// Convert wide (UTF‑16) → narrow (char)
					WideCharToMultiByte(
						CP_UTF8, 0,
						widePath, -1,
						result, MAX_PATH,
						nullptr, nullptr
					);

					CoTaskMemFree(widePath);
				}
				item->Release();
			}
		}
		fileDialog->Release();
	}

	CoUninitialize();
	return result;   // empty string if user cancels
}


int main() {
	 
	vector<char> vecPE;
	const char* filePath = OpenFileAndGetPath();
	openPEFile(vecPE, filePath);
	parsePE(vecPE);


	
	// For reading current .exe file (loaded in RAM by loader)





	return 0;
}