package client;
//
import static java.net.HttpURLConnection.HTTP_OK;
import java.io.DataInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Path;
import java.security.DigestOutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.zip.DeflaterInputStream;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.xml.sax.SAXException;
import xsigparser.XsignatureParser;
//
final class UPNAValideClientTask {

  static private final String CLASS_NAME = UPNAValideClientTask.class.getName();
  static private final Logger LOGGER = Logger.getLogger(CLASS_NAME);

  static final DocumentBuilderFactory PARSER_FACTORY;
  
  static {
    // Se instancia la factoría de parsers.
    PARSER_FACTORY = DocumentBuilderFactory.newInstance();
    try {

      // Se configura la factoría de parsers.
      PARSER_FACTORY.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
      PARSER_FACTORY.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
      // Es fundamental que el parser del documento
      // de firma XML pueda tratar espacios de nombres.
      PARSER_FACTORY.setNamespaceAware(true);
      PARSER_FACTORY.setExpandEntityReferences(false);
      
      LOGGER.config("factoría configurada");

    } catch (final ParserConfigurationException ex) {
      System.err.printf("Problema de configuración del parser XML");
      System.exit(0);
    }
  }

  // Ficheros que participan en la validación
  private final File signatureFile;
  private final File documentFile;
  // Nodo raíz <XSIGNATURE> del documento de firma
  private final Element xsignature;

  public UPNAValideClientTask (final String filename)
          throws FileNotFoundException, ParserConfigurationException {

    final FileSystem fileSystem = FileSystems.getDefault();

    // Documento académico
    final Path pathToDocument = fileSystem.getPath("data", "client", filename);
    this.documentFile = pathToDocument.toFile();
    if (!documentFile.exists()) {
      throw new FileNotFoundException(documentFile.getName());
    }

    //Documento de firma XML
    final Path pathToSignatureFile = fileSystem.getPath("data", "client", filename + ".xsig");
    this.signatureFile = pathToSignatureFile.toFile();
    if (!signatureFile.exists()) {
      throw new FileNotFoundException(signatureFile.getName());
    }

    // Representación en memoria del documento de firma XML
    final Document document = getDOM(signatureFile);
    if (document == null)
      throw new IllegalArgumentException("Problema al procesar fichero con firma XML");
    this.xsignature = document.getDocumentElement();
  
  }

  public boolean verify () throws IOException, URISyntaxException {
    return verifyDigest() ? verifySignature() : false;
  }

  private Document getDOM (final File signatureFile) {

    // Construir el objeto Document a partir del contenido del fichero de firma
    // En su caso, hay que atrapar, registrar excepciones y devolver null.
    
    try {
        final DocumentBuilder built=PARSER_FACTORY.newDocumentBuilder();
        return built.parse(signatureFile);
    }catch(final ParserConfigurationException ex){
        LOGGER.log(Level.SEVERE,"problema di configurazione",ex);
    }catch(final SAXException ex){
        LOGGER.log(Level.WARNING,"formato file non corretto",ex);
    }catch(final IOException ex){
        LOGGER.log(Level.WARNING,"problema Input/Output",ex);
    }
    return null;

  }

  private boolean verifyDigest () throws FileNotFoundException {

    // 1: extraer nombre de algoritmo de resumen digital e instanciar objeto
    // 2: extraer resumen digital contenido en el documento de firma
    final XsignatureParser parser=new XsignatureParser();
    final MessageDigest mess;
    final String resume;
    
    try {
        final String algoritmo=parser.getDigestAlgorithm(xsignature).trim();
        mess=MessageDigest.getInstance(algoritmo);
        resume=parser.getDigestValue(xsignature).trim();
    }catch(final NoSuchAlgorithmException ex){
        LOGGER.log(Level.WARNING,"algoritmo non corretto",ex);
        return false;
    }catch(final IllegalArgumentException ex){
        LOGGER.log(Level.WARNING,"documento non corretto",ex);
        return false;
    }
    
    
    // 3: obtener resumen digital del contenido del documento
    final String digest;
    try(final FileInputStream fileIn=new FileInputStream(documentFile);
            final DeflaterInputStream defIn=new DeflaterInputStream(fileIn);
            final DigestOutputStream in=new DigestOutputStream(OutputStream.nullOutputStream(),mess)){
        defIn.transferTo(in);
        digest=Base64.getEncoder().encodeToString(mess.digest());
    }catch(final FileNotFoundException ex){
        LOGGER.log(Level.WARNING,"documento non trovato",ex);
        throw ex;
    }catch(final IOException ex){
        LOGGER.log(Level.WARNING,"problema Input/Output",ex);
        return false;
    }
    
    
    // 4: comparar ambos resúmenes
    return (digest.compareTo(resume) == 0);

  }

  private boolean verifySignature () throws IOException, URISyntaxException {
    
    // 1: extraer URI del documento de firma e instanciar objeto de clase URI
    final XsignatureParser parser=new XsignatureParser();
    final URI uri;
    try{
        uri=new URI(parser.getServerURI(xsignature).trim());
    }catch(final URISyntaxException ex){
        LOGGER.log(Level.WARNING,"uri non corretta",ex);
        throw ex;
    }catch(final IllegalArgumentException ex){
        LOGGER.log(Level.WARNING,"problema Input/Output",ex);
        return false;
    }

    //2: instanciar un cliente HTTP, realizar la petición y procesar la respuesta
    try{
        final HttpClient http=HttpClient.newHttpClient();
        final HttpRequest richiesta=HttpRequest.newBuilder(uri).PUT(HttpRequest.BodyPublishers.ofFile(signatureFile.toPath())).build();
        final HttpResponse<InputStream> risposta=http.send(richiesta, HttpResponse.BodyHandlers.ofInputStream());
        
        
        if (risposta.statusCode()!=HTTP_OK){
            LOGGER.log(Level.WARNING,"risposta {0}",risposta.statusCode());
            return false;
        }
        
        try(final DataInputStream in=new DataInputStream(risposta.body())){
            return in.readBoolean();
        }
    }catch(final InterruptedException ex){
        LOGGER.log(Level.WARNING,"richiesta interrotta",ex);
        Thread.currentThread().interrupt();
        return false;
    }catch(final IOException ex){
        LOGGER.log(Level.WARNING,"problema Input/Output",ex);
        throw ex;
    }

  }

}
