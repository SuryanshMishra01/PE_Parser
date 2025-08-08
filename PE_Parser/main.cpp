#include<iostream>
#include<fstream>
#include<Windows.h>
#include<vector>
#include<string>


using namespace std;

void static openPEFile(vector<char>& vecPE, const char* filePath) {

	ifstream ifile(filePath,ios_base::binary);
	if (!ifile) {
		cout << "File was not opened !!" << endl;
		return;
	}
	cout << "File opened successfully !!"<<endl;
	ifile.seekg(0, ios::end);
	int size = ifile.tellg();
	vecPE.resize(size);
	ifile.seekg(ios::beg);
	ifile.read(vecPE.data(), size);
	ifile.close();


}



static IMAGE_SECTION_HEADER* findSectionAddress(vector<char>& vecPE, DWORD RVA,int peOffset, IMAGE_NT_HEADERS* imgNTHdr){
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


static void printImportDLLFunctions(IMAGE_IMPORT_DESCRIPTOR* importDesc, vector<char>& vecPE, int peOffset, IMAGE_NT_HEADERS* imgNTHdr) {
	
	IMAGE_SECTION_HEADER* imgSectnHdrofList = findSectionAddress(vecPE, importDesc->OriginalFirstThunk, peOffset, imgNTHdr);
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
			IMAGE_IMPORT_BY_NAME* imgbyName = (IMAGE_IMPORT_BY_NAME*)DLLFunctnThunk->u1.AddressOfData;
			cout << imgbyName->Name << endl;

			IMAGE_SECTION_HEADER* imgSectnHdrofFuncName = (IMAGE_SECTION_HEADER*)findSectionAddress(vecPE, (DWORD)imgbyName->Name, peOffset, imgNTHdr);
			int DLLFuncOffset{};

			if (imgSectnHdrofFuncName != nullptr) {
				DLLFuncOffset = imgSectnHdrofFuncName ->PointerToRawData + (imgbyName->Name
					- imgSectnHdrofFuncName ->VirtualAddress);
			}
			const char* DLLFuncName = (const char*)(vecPE.data() + DLLFuncOffset);
			cout << DLLFuncName << endl;



		}
			 

		totalFunc++;
		DLLFunctnThunk++;

	}
	cout << "Total functions imported: " << totalFunc << endl;
	cout << "Total functions imported by ordinal: " << ordinalFunc << endl;
	
}


static void printImportDLLName(IMAGE_IMPORT_DESCRIPTOR* importDesc, vector<char>& vecPE, int peOffset, IMAGE_NT_HEADERS* imgNTHdr) {
	IMAGE_SECTION_HEADER* imgSectnHdr = findSectionAddress(vecPE, importDesc->Name, peOffset, imgNTHdr);
	int DLLNameOffset{};

	if (imgSectnHdr != nullptr) {
		DLLNameOffset = imgSectnHdr->PointerToRawData + (importDesc->Name
			- imgSectnHdr->VirtualAddress);
	}
	const char* DLLName = (const char*)(vecPE.data() + DLLNameOffset);
	cout << "\nThe DLL Import: " << DLLName << endl;
	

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
	WORD magic = *(WORD*)(vecPE.data() + peOffset + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER));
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
	cout << "Time of Creation (TimeStamp): " << imgNTHdr->FileHeader.TimeDateStamp<<endl;
	cout << "Type of File: " << imgNTHdr->FileHeader.Characteristics << endl;
	cout << "---------------------Optional Header-------------------\n";
	cout << "Architecture used: ";
	
	if (imgNTHdr->OptionalHeader.Magic == 0x10b) cout << "32-Bit \n";
	else if (imgNTHdr->OptionalHeader.Magic == 0x20b) cout << "64-Bit \n";
	else cout << "Some other architecture not 32 or 64 Bit \n";
	
	
	IMAGE_DATA_DIRECTORY* ImgDataDirectory = imgNTHdr->OptionalHeader.DataDirectory;

	// finding the file offset of import table 
	int importTableFileOffset{};
	IMAGE_SECTION_HEADER*  impSectionHdr =  findSectionAddress(vecPE, ImgDataDirectory[1].VirtualAddress, peOffset, imgNTHdr);
	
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




int main() {
	 
	vector<char> vecPE;
	const char* filePath = "C:\\Users\\smishra\\OneDrive - WatchGuard Technologies Inc\\Documents\\C++ Practice\\Main.exe";

	openPEFile(vecPE, filePath);

	parsePE(vecPE);


	
	

	return 0;
}